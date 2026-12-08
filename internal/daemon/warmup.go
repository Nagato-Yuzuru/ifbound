package daemon

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/daemon/core"
	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/syslookup"
)

const (
	// WarmUpConcurrency is the maximum number of warm-up names in work at
	// one time. One lookup can give two reports (A and AAAA), and
	// ifbound-dns has 32 report slots: the warm-up leaves most of them to
	// the applications.
	WarmUpConcurrency = 4
	// WarmUpTimeout is the budget of the lookup of one warm-up name. The
	// report of a lookup does not depend on this budget: ifbound-dns
	// reports with its own budget, also after the lookup returned. It
	// does not follow the ack timeout.
	WarmUpTimeout = 5 * time.Second
)

// warmUp resolves the names of the configuration through the system
// resolver. The lookups go to ifbound-dns, and their reports learn the
// addresses of the names before an application asks.
// The warm-up itself writes nothing.
//
// A lookup is useful only when it goes to ifbound-dns. The system applies
// a new resolver entry after a delay, and ifbound-dns can be down for a
// short time, for example when launchd restarts it. So a name gets its
// lookup only after a probe proved the resolver path of its domain (see
// core.Proven), and once more after each later probe epoch in which the
// probe passed again.
//
// Only the Run goroutine calls its methods. Its lookups run on their own
// goroutines, outside the loop, so a slow lookup never delays a report.
type warmUp struct {
	lookup SystemResolver
	log    *slog.Logger
	// slots bounds the names in work of all warm-ups together. A stopped
	// warm-up starts no new name, but it does not stop the lookups that
	// it started: a system lookup can go on after Resolve returns (see
	// syslookup.Resolver), so each lookup keeps its slot until its own
	// budget ends.
	slots chan struct{}
	wg    sync.WaitGroup
	// cancel stops the warm-up of the configuration gen. It is nil
	// while the phase does not ack.
	cancel context.CancelFunc
	// wctx is the life of the rounds of that warm-up in the probe epoch.
	wctx context.Context //nolint:containedctx // the life of the rounds between two calls of sync
	gen  uint64
	// epoch is the probe epoch of wctx.
	epoch uint64
	// names is the warm-up names of the configuration gen.
	names []policy.Domain
	// looked holds, for each name that got a lookup in this warm-up, the
	// probe epoch of core.Proven at its last lookup.
	looked map[policy.Domain]uint64
	// round counts the rounds of this warm-up.
	round int
}

func newWarmUp(lookup SystemResolver, log *slog.Logger) *warmUp {
	return &warmUp{lookup: lookup, log: log, slots: make(chan struct{}, WarmUpConcurrency)}
}

// sync runs the warm-up of the active configuration while the phase
// acks. It stops the warm-up when the configuration changes or the
// phase stops acking. A warm-up starts again from its first name when
// the phase acks again: the reports of its lookups were not acked
// meanwhile. Each call starts one round for the names that a probe
// proved in a newer epoch than the epoch of their last lookup.
//
// A name can wait for a slot longer than its proof holds. So a new
// probe epoch stops the names that wait, and they get a new round after
// a probe passes in the new epoch. The lookups that already started run
// to their end.
func (w *warmUp) sync(ctx context.Context, l *loop) {
	_, open := l.gate.State.(core.Open)
	a, _ := l.active()
	epoch := core.ProbeEpoch(l.core)
	if w.cancel != nil && (!open || w.gen != a.Gen) {
		w.cancel()
		w.cancel = nil
	}
	if !open {
		return
	}
	if w.cancel == nil {
		w.wctx, w.cancel = context.WithCancel(ctx)
		w.gen, w.names, w.looked, w.round = a.Gen, core.WarmUpNames(a.Config), make(map[policy.Domain]uint64), 0
		w.epoch = epoch
	}
	if w.epoch != epoch {
		w.cancel()
		w.wctx, w.cancel = context.WithCancel(ctx)
		w.epoch = epoch
	}
	var names []policy.Domain
	for _, n := range w.names {
		epoch, proven := core.Proven(l.core, n)
		if last, done := w.looked[n]; !proven || done && last >= epoch {
			continue
		}
		w.looked[n] = epoch
		names = append(names, n)
	}
	if len(names) == 0 {
		return
	}
	w.round++
	wctx, round := w.wctx, w.round
	w.wg.Go(func() {
		r := w.pass(wctx, ctx, names)
		w.logRound(ctx, round, len(names), wctx.Err() != nil, r)
	})
}

// roundResult is the outcome of one round: the names whose lookup
// failed, the names without an answer, and the errors of the failed
// lookups.
type roundResult struct {
	failed, empty []string
	errs          []error
}

// warmOutcome is the outcome of the lookup of one name.
type warmOutcome uint8

const (
	warmResolved warmOutcome = iota // the lookup succeeded
	warmEmpty                       // the lookup gave no addresses in time
	warmFailed                      // the lookup failed
)

// add puts the outcome of the lookup of name into r.
func (r *roundResult) add(name policy.Domain, o warmOutcome, err error) {
	switch o {
	case warmResolved:
	case warmEmpty:
		r.empty = append(r.empty, name.String()) // normal: see warm
	case warmFailed:
		r.failed = append(r.failed, name.String())
		r.errs = append(r.errs, err) // the error of the lookup names the name
	default:
		r.failed = append(r.failed, name.String())
		r.errs = append(r.errs, err)
	}
}

// logRound writes the event of one warm-up round of count names. A
// failed lookup is a warning.
func (w *warmUp) logRound(ctx context.Context, round, count int, cancelled bool, r roundResult) {
	attrs := []slog.Attr{slog.Int(logattr.WarmUpRound, round), slog.Int(logattr.WarmUpNameCount, count)}
	if cancelled {
		attrs = append(attrs, slog.Bool(logattr.WarmUpCancelled, true))
	}
	if len(r.failed) > 0 {
		attrs = append(attrs, slog.Any(logattr.WarmUpFailed, r.failed))
	}
	if len(r.empty) > 0 {
		attrs = append(attrs, slog.Any(logattr.WarmUpEmpty, r.empty))
	}
	level := slog.LevelDebug
	if len(r.errs) > 0 {
		attrs = append(attrs, slog.String(logattr.ErrorType, logattr.ErrorTypeLookup),
			slog.String(logattr.ExceptionMessage, errors.Join(r.errs...).Error()))
		level = slog.LevelWarn
	}
	w.log.LogAttrs(ctx, level, "warm-up round", attrs...)
}

// pass starts the lookup of one name when a slot is free, until wctx
// ends. It returns when each lookup that it started has ended.
func (w *warmUp) pass(wctx, ctx context.Context, names []policy.Domain) roundResult {
	var (
		wg sync.WaitGroup
		mu sync.Mutex
		r  roundResult
	)
	for _, name := range names {
		if !w.acquire(wctx) {
			break
		}
		wg.Go(func() {
			defer func() { <-w.slots }()
			o, err := w.warm(ctx, name)
			mu.Lock()
			r.add(name, o, err)
			mu.Unlock()
		})
	}
	wg.Wait()
	return r
}

// acquire takes a slot. It reports false, with no slot, when wctx ends
// first.
func (w *warmUp) acquire(wctx context.Context) bool {
	select {
	case w.slots <- struct{}{}:
	case <-wctx.Done():
		return false
	}
	// select picks at random when both are ready.
	if wctx.Err() != nil {
		<-w.slots
		return false
	}
	return true
}

// warm resolves name. It returns the outcome and its error. The lookup
// ends with its budget or with ctx, the life of Run, and not with the
// warm-up: see warmUp.slots.
func (w *warmUp) warm(ctx context.Context, name policy.Domain) (warmOutcome, error) {
	lctx, cancel := context.WithTimeout(ctx, WarmUpTimeout)
	defer cancel()
	// The report of ifbound-dns learns the answer, so only the error
	// tells something here.
	_, err := w.lookup.Resolve(lctx, name.String())
	switch {
	case err == nil || ctx.Err() != nil:
		return warmResolved, nil
	case errors.Is(err, syslookup.ErrNotFound) || errors.Is(err, context.DeadlineExceeded):
		// A name without addresses is normal, for example the domain of
		// a suffix destination. At the deadline, the system lookup and its
		// report can still complete.
		return warmEmpty, err
	default:
		return warmFailed, err
	}
}

// wait returns when every lookup of every warm-up has returned.
func (w *warmUp) wait() { w.wg.Wait() }
