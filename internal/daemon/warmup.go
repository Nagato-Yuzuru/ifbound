package daemon

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/Nagato-Yuzuru/ifbound/internal/daemon/core"
	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/syslookup"
)

// warmUp runs the lookups of the core.WarmUp effects: it resolves names
// of the configuration through the system resolver. The lookups go to
// ifbound-dns, and their reports learn the addresses of the names before
// an application asks. The warm-up itself writes nothing.
//
// core gives a WarmUp only for names whose resolver path a probe proved
// in the current probe epoch, and only while the phase acks. A lookup of
// another name would not go to ifbound-dns, and a report in another
// phase gets no ack. A name can wait for a slot longer than its proof
// holds, so keep stops the names that wait when the proof ends.
//
// Only the Run goroutine calls its methods. Its lookups run on their own
// goroutines, outside the loop, so a slow lookup never delays a report.
type warmUp struct {
	lookup SystemResolver
	log    *slog.Logger
	// slots bounds the lookups in work: ProbeConcurrency. One lookup can
	// give two reports (A and AAAA), and ifbound-dns has 32 report slots:
	// the warm-up leaves most of them to the applications. A lookup keeps
	// its slot until its own budget ends, also after keep stopped its
	// names: a system lookup can go on after Resolve returns (see
	// syslookup.Resolver).
	slots chan struct{}
	wg    sync.WaitGroup
	// stop stops the starts of the lookups of the probe epoch. It is nil
	// when no lookup started since the last stop.
	stop context.CancelFunc
	// starts is the life of those starts.
	starts context.Context //nolint:containedctx // the life of the lookups between two calls of keep
	// epoch is the probe epoch of those starts. A new configuration also
	// starts a new epoch.
	epoch uint64
}

func newWarmUp(lookup SystemResolver, log *slog.Logger) *warmUp {
	return &warmUp{lookup: lookup, log: log, slots: make(chan struct{}, ProbeConcurrency)}
}

// keep stops the names that wait for a slot when the phase does not ack,
// or when the probe epoch is not epoch any more: the proof of their
// resolver path ended. core gives a new WarmUp for them after a probe
// passes in the new epoch. The lookups that already started run to
// their end.
func (w *warmUp) keep(open bool, epoch uint64) {
	if w.stop != nil && (!open || w.epoch != epoch) {
		w.stop()
		w.stop = nil
	}
}

// start resolves the names of e under the probe epoch. It writes one
// event when each lookup that it started has ended. ctx is the life of
// Run.
func (w *warmUp) start(ctx context.Context, epoch uint64, e core.WarmUp) {
	if w.stop == nil {
		w.starts, w.stop = context.WithCancel(ctx)
		w.epoch = epoch
	}
	starts := w.starts
	w.wg.Go(func() {
		r := w.resolve(starts, ctx, e.Names)
		w.logResult(ctx, len(e.Names), starts.Err() != nil, r)
	})
}

// warmResult is the outcome of the lookups of one WarmUp: the names
// whose lookup failed, the names without an answer, and the errors of
// the failed lookups.
type warmResult struct {
	failed, empty []string
	errs          []error
}

// logResult writes the event of the lookups of one WarmUp of count
// names. A failed lookup is a warning.
func (w *warmUp) logResult(ctx context.Context, count int, cancelled bool, r warmResult) {
	attrs := []slog.Attr{slog.Int(logattr.WarmUpNameCount, count)}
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
	w.log.LogAttrs(ctx, level, "warm-up", attrs...)
}

// resolve starts the lookup of one name when a slot is free, until
// starts ends. It returns when each lookup that it started has ended.
func (w *warmUp) resolve(starts, ctx context.Context, names []policy.Domain) warmResult {
	var (
		wg sync.WaitGroup
		mu sync.Mutex
		r  warmResult
	)
	for _, name := range names {
		if !w.acquire(starts) {
			break
		}
		wg.Go(func() {
			defer func() { <-w.slots }()
			err := w.lookupName(ctx, name)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
			case errors.Is(err, syslookup.ErrNotFound) || errors.Is(err, context.DeadlineExceeded):
				// A name without addresses is normal, for example the
				// domain of a suffix destination. At the deadline, the
				// system lookup and its report can still complete.
				r.empty = append(r.empty, name.String())
			default:
				r.failed = append(r.failed, name.String())
				r.errs = append(r.errs, err) // the error of the lookup names the name
			}
		})
	}
	wg.Wait()
	return r
}

// acquire takes a slot. It reports false, with no slot, when starts ends
// first.
func (w *warmUp) acquire(starts context.Context) bool {
	select {
	case w.slots <- struct{}{}:
	case <-starts.Done():
		return false
	}
	// select picks at random when both are ready.
	if starts.Err() != nil {
		<-w.slots
		return false
	}
	return true
}

// lookupName resolves name with ProbeBudget. The lookup ends with its
// budget or with ctx, the life of Run, and not with keep: see
// warmUp.slots. It returns nil when ctx ended.
func (w *warmUp) lookupName(ctx context.Context, name policy.Domain) error {
	lctx, cancel := context.WithTimeout(ctx, ProbeBudget)
	defer cancel()
	// The report of ifbound-dns learns the answer, so only the error
	// tells something here.
	_, err := w.lookup.Resolve(lctx, name.String())
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// wait returns when every lookup has returned.
func (w *warmUp) wait() { w.wg.Wait() }
