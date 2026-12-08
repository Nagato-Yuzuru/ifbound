package daemon

import (
	"context"
	"errors"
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
// the handles of the platform, the open book, the channels of the work
// that runs outside the loop, and the Apply requests that wait for their
// reply. Only the Run goroutine touches it. It decides nothing: each
// decision, and each fact that a decision reads, is in core.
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
	book  addrBook
	facts addrstore.BookFacts
	store string // the path of the stored configuration
	log   *slog.Logger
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

	// afterEffect is Daemon.afterEffect.
	afterEffect func(core.Effect)

	// asked holds each Apply from its core.ApplyAsked to its
	// core.ApplyDone. nextApply is the ID of the last one.
	asked     map[core.ApplyID]applyRequest
	nextApply core.ApplyID
}

func newShell(c Config, openBook openBookFunc, prove func(context.Context, policy.Domain) error, pub *atomic.Pointer[Status], view *atomic.Pointer[reportView]) *shell {
	s := core.New(time.Now(), c.Accounts != nil)
	return &shell{
		rec:       c.Platform,
		addrStore: c.AddrStore,
		snapshot:  c.Snapshot,
		openBook:  openBook,
		store:     c.ConfigPath,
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
		asked:          make(map[core.ApplyID]applyRequest),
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

// applyRequest is one Apply on its way through the loop.
type applyRequest struct {
	// store checks and stores the configuration of the Apply, as
	// configstore.Store does.
	store func() (policy.Config, configstore.Digest, error)
	// reply has room for the one result, so the loop never waits for
	// the client.
	reply chan applyResult
}

// applyResult is the reply to an Apply. st is the status after the
// Apply when its configuration became the active one, and err the error
// of core.ApplyDone. pass is the error of the last convergence.
type applyResult struct {
	st   Status
	err  error
	pass error
}

// ask gives the Apply of req to core. The drain stores the
// configuration, and the pass that Run starts after it converges and
// replies: the client of req does not decide any of them.
func (sh *shell) ask(ctx context.Context, req applyRequest) {
	sh.nextApply++
	sh.asked[sh.nextApply] = req
	sh.drive(ctx, core.ApplyAsked{At: time.Now(), ID: sh.nextApply})
}

// storeConfig runs the store of the Apply e.ID.
func (sh *shell) storeConfig(e core.StoreConfig) core.ConfigStored {
	cfg, digest, err := sh.asked[e.ID].store()
	return core.ConfigStored{At: time.Now(), ID: e.ID, Config: cfg, Digest: digest, Err: err}
}

// endApply writes the event of the Apply e.ID and replies to its
// client. The digest of the event is the one of the configuration that
// runs after the Apply: after a refused store, it is the one that still
// runs. It publishes the status before the reply, so a Status call
// after Apply returned sees the Apply.
func (sh *shell) endApply(ctx context.Context, e core.ApplyDone) {
	attrs := []slog.Attr{slog.String(logattr.EnforcementState, core.PhaseOf(sh.core).Lifecycle.String())}
	if a, ok := sh.active(); ok {
		attrs = append(attrs, slog.String(logattr.ConfigDigest, a.Digest.String()))
	}
	if e.HadConfig {
		attrs = append(attrs, slog.String(logattr.ConfigPreviousDigest, e.Previous.String()))
	}
	level := slog.LevelInfo
	if e.Err != nil {
		// A daemon that stops degrades nothing.
		if e.ErrType != logattr.ErrorTypeStopped {
			level = slog.LevelWarn
		}
		attrs = append(attrs, slog.String(logattr.ErrorType, e.ErrType), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	}
	sh.log.LogAttrs(ctx, level, "apply", attrs...)

	req := sh.asked[e.ID]
	delete(sh.asked, e.ID)
	res := applyResult{err: e.Err, pass: core.PassErr(sh.core)}
	if e.Applied {
		sh.publish()
		res.st = statusOf(sh.core)
	}
	req.reply <- res
}
