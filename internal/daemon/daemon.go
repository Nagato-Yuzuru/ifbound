// Package daemon runs the ifboundd event loop.
//
// One goroutine, started by Run, drives the platform through a
// reconcile.Reconciler. Every event but a DNS report goes to it: an
// interface change, the self-heal and expiry timers, a configuration
// change, and a firewall change that the watcher finds. Other
// goroutines talk to it only through requests with a reply channel, so
// its state needs no lock. It holds the address book (see
// addrstore); the committer goroutine of the book writes it. The
// decisions, the phase, and the timers are in core.Step and
// core.PhaseOf; the loop runs their effects (see drive).
//
// A DNS report runs on the goroutine of its caller (see Daemon.Observe).
// It reads the gate and the book that the loop publishes, and it uses
// the Backend in a shared section of the reconcile.Guard, while each
// convergence holds an exclusive section. Its outcome goes to the loop
// later, and the book tells the loop its new facts.
//
// Every event that can change the desired state ends in the same
// convergence. Crash recovery, an external flush, and a configuration
// change therefore all take one path. Shutdown removes no rule and no
// resolver entry: enforcement stays in place while the daemon is down.
//
// An acknowledgement of a report means: the addresses are in the tables
// of the matching policies, in the address book on disk, and the ruleset that
// the last convergence installed for the current configuration and
// interfaces is still loaded. See State for when the daemon acknowledges.
//
// macOS answers a name from the host file before it asks DNS. Each
// convergence first reads the host file again if it changed, and the
// addresses of its entries for protected names go into the tables. See
// Daemon.Run.
//
// When the daemon starts to ack reports, and after each configuration
// change, it warms up: it resolves the listed names through the system
// resolver, so that their addresses are blocked before an
// application asks. A probe first proves that the lookups go to
// ifbound-dns, and their reports take the normal path. See Daemon.Run.
//
// The configuration comes from the stored file of configstore. Run loads
// it at start, and only Apply replaces it. See Daemon.Run and
// Daemon.Apply.
//
// The ruleset limits a scoped policy to its users and groups by their
// ids. The daemon reads these ids outside the loop, after the first
// convergence, after each configuration change, and at each self-heal.
// See Daemon.Run.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/configstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/daemon/core"
	"github.com/Nagato-Yuzuru/ifbound/internal/ipc"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

const (
	// SelfHealInterval is the period of the convergence that repairs
	// external changes, such as a flushed table.
	SelfHealInterval = core.SelfHealInterval
	// InterfaceDebounce is the delay from the first interface change to
	// the convergence. Changes inside the delay share that convergence.
	InterfaceDebounce = core.InterfaceDebounce
	// ProbeConcurrency is the maximum number of probes in work at one
	// time.
	ProbeConcurrency = core.ProbeConcurrency
	// ProbeRetryMin is the wait before the next probe of a domain after
	// its first failed probe in a row. Each further failure doubles the
	// wait up to ProbeRetryMax.
	ProbeRetryMin = core.ProbeRetryMin
	// ProbeRetryMax is the longest wait before the next probe of a
	// domain whose probes fail.
	ProbeRetryMax = core.ProbeRetryMax
	// ProbeBackstop is the wait before the next probe of a domain after
	// a probe that passed.
	ProbeBackstop = core.ProbeBackstop
)

// Errors of the request methods.
var (
	// ErrNotReady rejects a report while the daemon is in StateStarting.
	ErrNotReady = core.ErrNotReady
	// ErrUnenforced rejects a report while the installed enforcement is
	// missing or void: in StateUnenforced, or when the loaded ruleset is
	// not the installed one.
	ErrUnenforced = core.ErrUnenforced
	// ErrStopped means Run has returned.
	ErrStopped = errors.New("daemon: stopped")
	// ErrAlreadyRunning is the error of a second Run call.
	ErrAlreadyRunning = errors.New("daemon: Run already called")
	// ErrBadConfig is the error of Run when a field of Config is not
	// valid.
	ErrBadConfig = errors.New("daemon: bad Config")
)

// SystemResolver resolves a name through the system resolver, as an
// application does. syslookup.Resolver implements it. The daemon uses it
// to send probe names (see ipc.ProbePrefix) and the names of the
// warm-up. It ignores the addresses: only the report from ifbound-dns
// counts. The warm-up logs the error, and it treats an error that wraps
// syslookup.ErrNotFound as normal. The deadline of ctx is the budget of
// the call.
type SystemResolver interface {
	Resolve(ctx context.Context, name string) ([]netip.Addr, error)
}

// Config holds what the daemon needs at start.
type Config struct {
	// ConfigPath is the path of the stored configuration (see
	// configstore). Run loads it at start, and Apply replaces it. The
	// retain of the first configuration that the daemon gets is fixed
	// for the life of the daemon. It must be absolute and clean.
	ConfigPath string
	// ConfigGID is the group that Apply gives the stored configuration:
	// the group of ifbound-dns (layout.Group), so that ifbound-dns can
	// read it. Zero is not valid: the group of ifbound-dns is never
	// wheel, so a zero is a field that the caller did not set. A
	// negative value keeps the group of the new file, for tests.
	ConfigGID int
	// AddrStore is the path of the address book directory (see
	// addrstore; layout.AddrBook on the real system). It must be
	// absolute and clean.
	AddrStore string
	// Snapshot is the path of the JSON snapshot of the address book that
	// earlier versions wrote (layout.Snapshot on the real system). Each
	// open of AddrStore merges it into the book when it exists, and
	// removes it. Empty means none.
	Snapshot string
	// Hosts reads the host file. It is required.
	Hosts HostsReader
	// Platform converges the platform state. All its fields are required.
	Platform reconcile.Reconciler
	// Lookup sends the probe names and the warm-up names through the
	// system resolver. It is required.
	Lookup SystemResolver
	// Accounts looks up the ids of the users and groups of each scope.
	// Nil means no reader: the daemon knows no account, so each scoped
	// policy loses its scope and applies to all traffic (fail closed),
	// and the state is StateDegraded.
	Accounts AccountReader
	// Logger receives state changes and enforcement changes. Nil discards
	// them.
	Logger *slog.Logger
}

// request runs on the loop goroutine with the loop context.
type request func(ctx context.Context, l *loop)

// Daemon is the ifboundd core. Create it with New and start it with Run.
// Its methods are safe for concurrent use. It implements ipc.Handler and
// ipc.ProbeHandler.
//
// The daemon learns of a problem that voids enforcement and keeps the
// loaded ruleset, such as a quick pass rule that comes before the anchor,
// only at a convergence: until then, reports are still acknowledged, and
// addresses that were acknowledged earlier are exposed. The self-heal
// comes every SelfHealInterval. When the change that made the problem
// also changed the firewall digest, such as a new main ruleset, the
// watcher usually starts a convergence earlier (see Run).
//
// A disabled firewall is not such a problem, and neither is a main
// ruleset that does not call the anchor: the Backend then reports no
// loaded ruleset, so no report gets an acknowledgement. Addresses that
// were acknowledged earlier are exposed until a Load of a convergence
// enables the firewall again and adds the call. In a phase that acknowledges, the next
// report that matches a policy starts that convergence. In a phase that
// does not acknowledge, a report starts no convergence: the next
// convergence, usually the one that the watcher starts, does the Load.
// The Backend can refuse the Load. The pf Backend enables the firewall at most once in
// pfbackend.EnableInterval, which is longer than SelfHealInterval. When
// another tool disables the firewall again and again, the firewall can
// stay disabled across several self-heals. The convergence that enables
// the firewall reads the Backend again after its Load, so
// acknowledgements start again with that convergence.
type Daemon struct {
	cfg      Config
	requests chan request
	done     chan struct{}
	started  atomic.Bool
	// status is the Status that the loop published last. The loop
	// publishes after each request and at the end of each pass, so
	// Status never waits for the loop.
	status atomic.Pointer[Status]
	// store is configstore.Store. A test can replace it before Run.
	store storeFunc
	// openBook opens the address book. A test can replace it before Run.
	openBook openBookFunc

	// view is what a report reads of the loop. The loop publishes it.
	view atomic.Pointer[reportView]
	// reports carries the outcomes of the reports to the loop.
	reports *reportCell

	// probes are the probe names that a probe waits for. The probe
	// reports do not go through the loop: a probe report must never wait
	// for anything.
	probesMu sync.Mutex
	probes   map[string]*probeWait
}

var (
	_ ipc.Handler      = (*Daemon)(nil)
	_ ipc.ProbeHandler = (*Daemon)(nil)
)

// New returns a daemon in StateStarting. It does no I/O; Run does.
func New(cfg Config) *Daemon {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	d := &Daemon{
		cfg:      cfg,
		store:    configstore.Store,
		openBook: openStore,
		requests: make(chan request),
		done:     make(chan struct{}),
		probes:   make(map[string]*probeWait),
		reports:  newReportCell(),
	}
	d.view.Store(newView(core.Gate{State: core.Closed{Err: ErrNotReady}}, nil))
	d.status.Store(&Status{State: StateStarting, Reasons: []string{core.ReasonNotLoaded}})
	return d
}

// check returns an error that wraps ErrBadConfig when a field of c is
// not valid.
func (c Config) check() error {
	switch {
	case !filepath.IsAbs(c.ConfigPath) || filepath.Clean(c.ConfigPath) != c.ConfigPath:
		return fmt.Errorf("%w: ConfigPath %q is not an absolute clean path", ErrBadConfig, c.ConfigPath)
	case !filepath.IsAbs(c.AddrStore) || filepath.Clean(c.AddrStore) != c.AddrStore:
		return fmt.Errorf("%w: AddrStore %q is not an absolute clean path", ErrBadConfig, c.AddrStore)
	case c.ConfigGID == 0:
		return fmt.Errorf("%w: ConfigGID is zero", ErrBadConfig)
	case c.Hosts == nil:
		return fmt.Errorf("%w: Hosts is nil", ErrBadConfig)
	case c.Platform.Guard == nil:
		return fmt.Errorf("%w: Platform.Guard is nil", ErrBadConfig)
	default:
		return nil
	}
}

// Run is the event loop. It loads the stored configuration and the
// address book, converges, and then serves events until ctx ends. When
// ctx ends, it closes the book: each acknowledged lease is already
// durable. It returns
// nil when ctx ends, ErrAlreadyRunning when called a second time, and
// an error that wraps ErrBadConfig when a field of Config is not valid.
//
// A stored configuration that does not load, such as a missing or a
// damaged file, puts the daemon in StateUnenforced with the load error
// as the reason. The daemon then converges nothing, so it keeps the
// platform state that it finds, and it acknowledges no report. It does
// not read the file again: only Apply gives it a configuration. A stored
// configuration that fails policy.Config.CheckUpstreams still applies;
// the failure makes the state StateDegraded.
//
// An address book that does not open, such as one whose JSON snapshot
// does not import or one that another process holds, keeps the daemon in
// StateStarting, with the open error as the first reason. The daemon then still loads the ruleset and
// adds the IP and CIDR destinations and the host addresses to their
// tables, but it drops no table, also not the table of a policy that the
// configuration removed, and it removes only the entries that
// blockable.New refuses (see reconcile.Inputs.AddOnly). So after a
// reboot the destinations that need no book are blocked, and an address
// that the kernel tables hold stays blocked. A book with damage, a book
// whose last write a crash cut off, or a fresh book without an address
// of a configured policy, makes the daemon adopt the learned-looking kernel entries that
// the book does not hold, and save them, before it leaves StateStarting.
// A damaged place in the book does not stop the open: the daemon logs it,
// uses the rest, and is in StateDegraded while that book is open (see
// addrstore.Store.Damage). The self-heal timer retries the open and the
// convergence until both succeed. The first pass that opens the book is
// a normal convergence: it can remove entries.
//
// Each convergence first asks Config.Hosts for the version of the host
// file, and reads it again when the version changed. While the file
// has an entry for a name that matches a policy, the table of the policy
// holds the address of the entry; when the entry goes away, the next
// convergence removes the address. A missing file has no entries. A
// file that exists but cannot be read keeps the addresses of the last
// good read and makes the state StateDegraded until a read succeeds. A
// change takes effect at the next convergence, so for up to
// SelfHealInterval a new host entry is not blocked.
//
// Run probes the resolver path of each apex of the configuration, and of
// each domain that the convergence reports as shadowed: a probe proves
// that the queries for the names below the domain go to ifbound-dns
// (see Daemon.probe). The probes of a configuration start after its
// first convergence. Each domain gets a new probe at once after a new
// configuration, after a convergence that wrote or removed a resolver
// entry, and after a convergence that read another resolver state. A
// probe that fails tries again after ProbeRetryMin, and each further
// failure doubles the wait up to ProbeRetryMax. A probe that passed
// runs again after ProbeBackstop. At most ProbeConcurrency probes are in
// work at one time, outside the loop, and each one gets ProbeBudget.
// While the last probe of a domain failed, and before the first probe of
// a domain ended, the state is StateDegraded with a reason "ifbound-dns
// not connected" that names the domain. A configuration without names
// has no probe and no such reason.
//
// In StateReady and StateDegraded, Run resolves the names that the
// configuration lists through Config.Lookup: each exact destination and
// the domain of each suffix destination. A name gets its lookup after a
// probe proved the path of its domain, and once more after each later
// pass that follows a new configuration, a resolver write, or another
// resolver state. At most WarmUpConcurrency lookups are in work at one
// time, outside the loop, and each one gets WarmUpTimeout. A failed
// lookup is logged and skipped. The lookups stop when the state leaves
// these two states or the configuration changes, and then start again
// under the new state or configuration. The lookups that already
// started run to their end. Run returns after every lookup has returned.
//
// Run reads the users and groups that the scopes name through
// Config.Accounts after the first convergence, after each configuration
// change, and at each self-heal. So a changed id takes up to
// SelfHealInterval and the time of one read to apply. The read runs
// outside the loop, and at most one read is in work. When it ends, a
// convergence applies a changed snapshot. The first convergence uses no
// accounts, so each scope is dropped until the first read ends. A name
// that the host does not know drops the scope of its policy, so that
// policy applies to all traffic. A name whose lookup fails keeps the id
// of its last good lookup; without one, its scope is dropped. Each of
// these makes the state StateDegraded, and so does a read that takes
// longer than AccountReadTimeout. Run does not wait for a lookup that
// hangs: the lookup goes on after Run returns, until its system call
// returns, and its result is dropped.
//
// Run polls the firewall for a change that another program makes, such
// as a disabled pf or a flushed or replaced main ruleset (see
// reconcile.Guard.Changed): every WatchPeriod, and every WatchFastPeriod
// until WatchFastFor after the last interface change. A poll that finds
// a change starts a convergence, which reads the firewall and loads the
// ruleset again when the change took it out of effect. The gate stays
// open meanwhile: the check of each report refuses the ack while the
// ruleset is not in effect, and a harmless change must not stop the
// acks. When changes come again soon after a repair, the convergence
// waits from core.RepairBackoffMin up to core.RepairBackoffMax, until a
// quiet time of core.RepairQuiet. The daemon never stops these repairs.
// A poll that fails makes the state StateDegraded until a poll
// succeeds.
func (d *Daemon) Run(ctx context.Context) error {
	if err := d.cfg.check(); err != nil {
		return err
	}
	if !d.started.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	warm := newWarmUp(d.cfg.Lookup, d.cfg.Logger)
	// The warm-up ends with ctx. Run waits for its lookups after done
	// closes: a lookup can wait for its report, and that report then
	// ends with ErrStopped.
	defer warm.wait()
	defer close(d.done)

	l := newLoop(d.cfg, d.store, d.openBook, d.probe, &d.status, &d.view)
	// Each probe ends with ctx, and its result has room in the channel.
	defer l.probing.Wait()
	// Before done closes, so that a new daemon can open the book. The
	// reports stop first: a closed gate turns away each new report, and
	// the exclusive section waits for each report that runs.
	defer d.cfg.Platform.Guard.Exclusive(func(reconcile.Backend) { l.closeBook() })
	defer publishView(&d.view, core.Gate{State: core.Closed{Err: ErrStopped}}, nil)
	watch := newWatcher(d.cfg.Platform.Guard.Changed)
	watchCtx, stopWatch := context.WithCancel(ctx)
	var watching sync.WaitGroup
	watching.Go(func() { watch.run(watchCtx) })
	// The watcher stops first: it uses the Guard, and the loop no
	// longer takes its results.
	defer func() {
		stopWatch()
		watching.Wait()
	}()
	l.loadStored(ctx)
	wake := time.NewTimer(0) // armWake sets it before the first select
	defer wake.Stop()
	changes := d.cfg.Platform.Inventory.Changes()

	for {
		if l.pending != "" {
			_ = l.converge(ctx, l.pending) //nolint:errcheck // the phase holds the outcome
		}
		l.armWake(wake)
		warm.sync(ctx, l)
		l.publish(ctx)
		select {
		case <-ctx.Done():
			return nil
		case req := <-d.requests:
			req(ctx, l)
		case <-d.reports.ready:
			for _, ev := range d.reports.drain() {
				l.drive(ctx, ev)
			}
			// Before the convergence that a failure asks for: Status
			// tells the failure while the repair runs.
			l.publish(ctx)
		case f := <-l.factsChan():
			l.facts = f
			l.drive(ctx, core.BookChanged{At: time.Now(), Facts: f})
		case <-changes:
			watch.kick()
			l.drive(ctx, core.InterfacesChanged{At: time.Now()})
		case ev := <-watch.events:
			l.drive(ctx, ev)
		case r := <-l.accountResults:
			r.At = time.Now()
			l.drive(ctx, r)
		case now := <-wake.C:
			l.drive(ctx, core.Tick{At: now})
		case r := <-l.probeResults:
			r.At = time.Now()
			l.drive(ctx, r)
		}
	}
}

// Apply checks, stores, and applies the configuration in data. It runs
// configstore.Store on Config.ConfigPath, and then converges. The new
// configuration applies also when the convergence fails: the daemon then
// acknowledges no report until a convergence succeeds, and the self-heal
// timer retries it. A new retain applies only after a restart; see
// Status.RetainRestart.
//
// Apply returns the status after the convergence, with the digest of the
// stored file. A failed convergence does not make an error: the status
// tells the outcome. Status shows the new digest from the rename of the
// stored file, also while the convergence runs.
//
// A refused data, such as one that fails policy.Parse or
// policy.Config.CheckUpstreams, and a failed store change nothing: not
// the stored file, not the running configuration. The error then comes
// from configstore.Store, and an invalid data wraps a
// *policy.FieldError. Apply does not start the store after ctx ends: the
// error then wraps ctx.Err(). See call for ErrStopped. An error that
// wraps configstore.ErrNotDurable comes with the status of the applied
// configuration: the new file is in place, but a crash can bring back
// the old one.
//
// The store runs on the loop, so reports wait for it. This serializes
// each Apply with the configuration that runs.
func (d *Daemon) Apply(ctx context.Context, data []byte) (Status, error) {
	type result struct {
		st  Status
		err error
	}
	r, cerr := call(ctx, d, func(loopCtx context.Context, l *loop) result {
		st, err := l.apply(loopCtx, ctx, data)
		return result{st, err}
	})
	if cerr != nil {
		return Status{}, cerr
	}
	return r.st, r.err
}

// Status returns a copy of the daemon state that the loop published
// last. It does not wait for the loop, so it answers also during a slow
// convergence. The copy is never older than the last request that
// returned, and than the last loop pass that ended. A report is no
// request: its failure shows in the copy once the loop takes it, before
// the convergence that the failure asks for. Before Run starts,
// it is the status of StateStarting. It returns ErrStopped when Run has
// returned. ctx is not used: Status does not block.
func (d *Daemon) Status(context.Context) (Status, error) {
	select {
	case <-d.done:
		return Status{}, ErrStopped
	default:
	}
	st := *d.status.Load()
	st.Reasons = slices.Clone(st.Reasons)
	st.Warnings = slices.Clone(st.Warnings)
	return st, nil
}

// call runs f on the loop goroutine and returns its result. The loop
// publishes its status before the reply, so a Status call after call
// returns sees the effect of f. A report is no request: its outcome
// reaches Status when the loop takes it, after Observe returned. Its
// error is
// ctx.Err() when ctx ends before the loop takes the request, and
// ErrStopped when Run has returned; f then did not run. Once the loop
// takes the request, call waits for the result and ignores ctx, so the
// caller always learns the outcome of what ran. The wait is bounded: the
// platform calls that f makes finish in bounded time.
func call[R any](ctx context.Context, d *Daemon, f func(context.Context, *loop) R) (R, error) {
	reply := make(chan R, 1)
	req := func(loopCtx context.Context, l *loop) {
		r := f(loopCtx, l)
		l.publish(loopCtx)
		reply <- r
	}
	var zero R
	select {
	case d.requests <- req:
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-d.done:
		return zero, ErrStopped
	}
	return <-reply, nil
}
