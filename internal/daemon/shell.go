package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/addrstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/configstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/daemon/core"
	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

// errNoConfig is the error of a convergence while the daemon has no
// configuration.
var errNoConfig = errors.New("daemon: no configuration")

// storeFunc stores a configuration as configstore.Store does.
type storeFunc func(path string, data []byte, gid int) (policy.Config, configstore.Digest, error)

// shell is what the Run goroutine needs to run the effects of core.Step:
// the handles of the platform, the open book, and the channels of the
// work that runs outside the loop. Only the Run goroutine touches it. It
// decides nothing: each decision, and each fact that a decision reads,
// is in core.
type shell struct {
	rec reconcile.Reconciler
	// addrStore is the path of the address book, and snapshot the path
	// of the JSON snapshot that each open of the book merges.
	addrStore string
	snapshot  string
	openBook  openBookFunc
	// book is the open address book. It is not nil exactly while core
	// is core.BookAdopting or core.BookLoaded, before core.CloseBook.
	// facts are the latest facts that it sent.
	book     addrBook
	facts    addrstore.BookFacts
	store    string // the path of the stored configuration
	storeGID int
	storeFn  storeFunc
	log      *slog.Logger
	// pub receives the status that Daemon.Status returns, and view the
	// view that Daemon.Observe reads.
	pub  *atomic.Pointer[Status]
	view *atomic.Pointer[reportView]

	// core is the state that core.Step decides on. Only step changes it.
	core core.State
	// passDue is true from a core.Converge to the start of its pass. core
	// gives no second Converge in that time, so one flag holds it.
	passDue bool
	// gate is core.GateOf(core) after the last Step.
	gate core.Gate
	// hostsReader reads the host file. mapped is the last mapping of a
	// good read of it.
	hostsReader HostsReader
	mapped      mappedHosts
	// accountReader is nil when there is no reader: the account
	// snapshot then stays zero.
	accountReader AccountReader
	// accountResults receives the result of the account read in flight.
	// It has room for one result, and core starts at most one read at a
	// time.
	accountResults chan core.AccountsRead

	// prove runs one probe below a domain: Daemon.probe.
	prove func(ctx context.Context, domain policy.Domain) error
	// probeResults receives the result of each probe. It has room for
	// core.ProbeConcurrency results, and core has at most that number of
	// probes in flight, so a send never waits.
	probeResults chan core.ProbeDone
	// probing counts the probe goroutines. Run waits for it at its end.
	probing sync.WaitGroup
	// warm runs the lookups of the core.WarmUp effects.
	warm *warmUp
}

func newShell(c Config, store storeFunc, openBook openBookFunc, prove func(context.Context, policy.Domain) error, pub *atomic.Pointer[Status], view *atomic.Pointer[reportView]) *shell {
	s := core.New(time.Now(), c.Accounts != nil)
	return &shell{
		rec:       c.Platform,
		addrStore: c.AddrStore,
		snapshot:  c.Snapshot,
		openBook:  openBook,
		store:     c.ConfigPath,
		storeGID:  c.ConfigGID,
		storeFn:   store,
		log:       c.Logger,
		pub:       pub,
		view:      view,
		core:      s,
		gate:      core.GateOf(s),

		hostsReader:    c.Hosts,
		accountReader:  c.Accounts,
		accountResults: make(chan core.AccountsRead, 1),
		prove:          prove,
		probeResults:   make(chan core.ProbeDone, core.ProbeConcurrency),
		warm:           newWarmUp(c.Lookup, c.Logger),
	}
}

// publish makes the status of the current state the one that
// Daemon.Status returns.
func (sh *shell) publish() {
	st := statusOf(sh.core)
	sh.pub.Store(&st)
}

// active returns the active configuration. It reports false when the
// daemon has no configuration.
func (sh *shell) active() (core.Active, bool) {
	c, ok := sh.core.Config().(core.Configured)
	return c.Active, ok
}

// loadConfig runs the load of the stored configuration at start. A
// configuration that does not load leaves the daemon without one: it
// then keeps the platform state that it finds and acknowledges nothing,
// until Apply gives it a configuration.
func (sh *shell) loadConfig() core.ConfigRead {
	cfg, digest, err := configstore.Load(sh.store)
	return core.ConfigRead{At: time.Now(), Config: cfg, Digest: digest, Err: err}
}

// pass runs the pass of the core.Converge that waits: the one path to
// the desired state. While the address book is not loaded, the
// convergence is add-only (see reconcile.Inputs.AddOnly) with no learned
// address: the ruleset, the IP and CIDR destinations, and the host
// addresses need no book, but a removal would unblock every learned
// address.
//
// The PassStarted drain reads the host file and loads the book first:
// adoption must know which kernel entries are host addresses. The pass
// then converges the whole desired state from the state after that
// drain, and gives the result to core as Converged.
func (sh *shell) pass(ctx context.Context) {
	sh.passDue = false
	sh.step(ctx, core.PassStarted{At: time.Now()})
	sh.drive(ctx, sh.converge(ctx))
}

// converge runs the convergence of a pass, after its PassStarted drain.
func (sh *shell) converge(ctx context.Context) core.Converged {
	c, ok := sh.core.Config().(core.Configured)
	if !ok {
		// core asks for no pass without a configuration. A pass with no
		// policy would remove each table.
		return core.Converged{At: time.Now(), Err: errNoConfig}
	}
	// Only a loaded book is a source: before its adoption and its first
	// expire, the book can hold entries that expired while the daemon
	// was down.
	var src reconcile.AddrSource = emptyBook{}
	_, loaded := c.Book.(core.BookLoaded)
	if loaded {
		src = sh.book
	}
	rep, epoch, err := sh.rec.Converge(ctx, reconcile.Inputs{
		Policies: c.Active.Config.Policies,
		Book:     src,
		Hosts:    sh.hostAddrs(ctx, c.Active),
		Apexes:   c.Active.Apexes,
		Listen:   c.Active.Config.DNS.Listen,
		Accounts: sh.core.AccountIDs(),
		AddOnly:  !loaded,
	})
	return core.Converged{At: time.Now(), Report: rep, Err: err, Epoch: epoch}
}

// apply stores data, gives the configuration to core, and runs the pass
// that core asks for. It does not start the store after caller
// ends. configstore.Store has no step between its temporary file and
// its rename for the check, so the check runs just before the store. A
// refused or failed store changes nothing and returns a zero Status. A
// store whose directory sync failed is in place, so it applies, and its
// error wraps configstore.ErrNotDurable. Each call writes one apply
// event.
func (sh *shell) apply(ctx, caller context.Context, data []byte) (Status, error) {
	before, hadConfig := sh.active()
	previous := before.Digest
	if err := caller.Err(); err != nil {
		err = fmt.Errorf("apply not started: %w", err)
		sh.logApply(ctx, previous, hadConfig, logattr.ErrorTypeCanceled, err)
		return Status{}, err
	}
	cfg, digest, err := sh.storeFn(sh.store, data, sh.storeGID)
	if err != nil && !errors.Is(err, configstore.ErrNotDurable) {
		sh.logApply(ctx, previous, hadConfig, storeErrType(err), err)
		return Status{}, err
	}
	sh.drive(ctx, core.ConfigRead{At: time.Now(), Config: cfg, Digest: digest})
	if sh.passDue {
		sh.pass(ctx)
	}
	sh.logApply(ctx, previous, hadConfig, logattr.ErrorTypeConfigNotDurable, err)
	return statusOf(sh.core), err
}

// storeErrType returns the error.type of an error of configstore.Store
// that changed nothing.
func storeErrType(err error) string {
	if _, ok := errors.AsType[*policy.FieldError](err); ok {
		return logattr.ErrorTypeConfigInvalid
	}
	return logattr.ErrorTypeConfigFile
}

// logApply writes the event of one Apply. The digest is the one of the
// configuration that runs after the Apply: after a refused store, it is
// the one that still runs. previous is the digest of the configuration
// that ran before, when hadConfig. errType is the error.type of a non-nil
// err. A caller that left before the start is info: nothing is degraded.
func (sh *shell) logApply(ctx context.Context, previous configstore.Digest, hadConfig bool, errType string, err error) {
	attrs := []slog.Attr{slog.String(logattr.EnforcementState, core.PhaseOf(sh.core).Lifecycle.String())}
	if a, ok := sh.active(); ok {
		attrs = append(attrs, slog.String(logattr.ConfigDigest, a.Digest.String()))
	}
	if hadConfig {
		attrs = append(attrs, slog.String(logattr.ConfigPreviousDigest, previous.String()))
	}
	level := slog.LevelInfo
	if err != nil {
		if errType != logattr.ErrorTypeCanceled {
			level = slog.LevelWarn
		}
		attrs = append(attrs, slog.String(logattr.ErrorType, errType), slog.String(logattr.ExceptionMessage, err.Error()))
	}
	sh.log.LogAttrs(ctx, level, "apply", attrs...)
}
