package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/daemon/core"
	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

// drive gives the outside event ev to core, runs the whole drain of it
// (see step), and then publishes the status. So Status is never older
// than the last drain that ended, and it tells the cause of a pass,
// such as a new configuration or a report failure, while the pass runs.
func (sh *shell) drive(ctx context.Context, ev core.Event) {
	sh.step(ctx, ev)
	sh.publish()
}

// step gives ev to core.Step and runs the effects that it returns, in
// their order. A sync effect runs on the loop, and runSync gives its
// result to step at once, before the next effect runs. So a sync chain
// ends before step returns. A Converge does not run its pass here:
// runSync keeps it, and Run starts the pass after the drain. So a pass
// never runs inside another pass, and Run takes an event between two
// passes. After each Step, the gate is the one of the new state.
//
// Each case gives the effect to the function of its sub sum, so the
// compiler checks the sub sum of each effect. gochecksumtype does not
// take a sub sum as a case, so the switch names each effect.
func (sh *shell) step(ctx context.Context, ev core.Event) {
	var effects []core.Effect
	sh.core, effects = core.Step(sh.core, ev)
	sh.gate = core.GateOf(sh.core)
	_, open := sh.gate.State.(core.Open)
	sh.warm.keep(open, core.ProbeEpoch(sh.core))
	sh.publishView()
	for _, e := range effects {
		switch e := e.(type) {
		case core.Converge:
			sh.runSync(ctx, e)
		case core.LoadConfig:
			sh.runSync(ctx, e)
		case core.StoreConfig:
			sh.runSync(ctx, e)
		case core.ReadHosts:
			sh.runSync(ctx, e)
		case core.ReadKernelHosts:
			sh.runSync(ctx, e)
		case core.OpenBook:
			sh.runSync(ctx, e)
		case core.AdoptBook:
			sh.runSync(ctx, e)
		case core.ExpireBook:
			sh.runSync(ctx, e)
		case core.PruneBook:
			sh.runSync(ctx, e)
		case core.CloseBook:
			sh.runSync(ctx, e)
		case core.ReadAccounts:
			sh.runAsync(ctx, e)
		case core.StartProbe:
			sh.runAsync(ctx, e)
		case core.WarmUp:
			sh.runAsync(ctx, e)
		case core.PhaseChanged:
			sh.emit(ctx, e)
		case core.StatesEnded:
			sh.emit(ctx, e)
		case core.PassEnded:
			sh.emit(ctx, e)
		case core.BookDamaged:
			sh.emit(ctx, e)
		case core.ApplyDone:
			sh.emit(ctx, e)
		case core.ProbeFailing:
			sh.emit(ctx, e)
		case core.AccountsOverdue:
			sh.emit(ctx, e)
		case core.AccountLookupsFailed:
			sh.emit(ctx, e)
		case core.HostsReadFailed:
			sh.emit(ctx, e)
		case core.KernelHostsFailed:
			sh.emit(ctx, e)
		case core.ReportPathFailed:
			sh.emit(ctx, e)
		case core.RepairPlanned:
			sh.emit(ctx, e)
		case core.WatchFailing:
			sh.emit(ctx, e)
		default:
			panic(fmt.Sprintf("daemon: unknown effect %T", e))
		}
		if sh.afterEffect != nil {
			sh.afterEffect(e)
		}
	}
}

// runSync runs e, and gives its result, if it has one, to step.
func (sh *shell) runSync(ctx context.Context, e core.SyncEffect) {
	var res core.Event
	switch e := e.(type) {
	case core.Converge:
		sh.passDue = true
		return
	case core.LoadConfig:
		res = sh.loadConfig()
	case core.StoreConfig:
		res = sh.storeConfig(e)
	case core.ReadHosts:
		res = sh.readHosts(ctx, e)
	case core.ReadKernelHosts:
		res = sh.readKernelHosts(ctx, e)
	case core.OpenBook:
		res = sh.openBookNow(e)
	case core.AdoptBook:
		res = sh.adoptBook(ctx, e)
	case core.ExpireBook:
		res = sh.expireBook(ctx, e)
	case core.PruneBook:
		res = sh.pruneBook(ctx, e)
	case core.CloseBook:
		sh.closeBook()
		return
	default:
		panic(fmt.Sprintf("daemon: unknown sync effect %T", e))
	}
	sh.step(ctx, res)
}

func (sh *shell) runAsync(ctx context.Context, e core.AsyncEffect) {
	switch e := e.(type) {
	case core.ReadAccounts:
		sh.readAccounts(ctx, e)
	case core.StartProbe:
		sh.startProbe(ctx, e)
	case core.WarmUp:
		sh.warm.start(ctx, core.ProbeEpoch(sh.core), e)
	default:
		panic(fmt.Sprintf("daemon: unknown async effect %T", e))
	}
}

// emit tells the outside of e: it writes the log event of e, and for an
// ApplyDone it also replies to the client.
func (sh *shell) emit(ctx context.Context, e core.OutEffect) {
	switch e := e.(type) {
	case core.ApplyDone:
		sh.endApply(ctx, e)
	case core.PhaseChanged:
		level := slog.LevelWarn
		if e.Phase.Lifecycle == StateReady {
			level = slog.LevelInfo
		}
		sh.log.LogAttrs(ctx, level, "state changed",
			slog.String(logattr.EnforcementState, e.Phase.Lifecycle.String()), slog.Any(logattr.EnforcementReasons, e.Phase.Reasons))
	case core.StatesEnded:
		// An end of states cannot be undone, so the event is info.
		names := make([]string, len(e.Policies))
		for i, p := range e.Policies {
			names[i] = string(p)
		}
		sh.log.LogAttrs(ctx, slog.LevelInfo, "pf states ended",
			slog.String(logattr.StatesCause, e.Cause), slog.Any(logattr.PolicyNames, names))
	case core.PassEnded:
		sh.logPass(ctx, e)
	case core.BookDamaged:
		sh.log.WarnContext(ctx, "address book damaged",
			slog.String(logattr.ErrorType, logattr.ErrorTypeSnapshot), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	case core.AccountsOverdue:
		sh.log.WarnContext(ctx, "account read takes longer than its budget")
	case core.AccountLookupsFailed:
		sh.logLookupsFailed(ctx, e)
	case core.HostsReadFailed:
		sh.log.WarnContext(ctx, "host file read failed",
			slog.String(logattr.ErrorType, logattr.ErrorTypeHostsRead), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	case core.KernelHostsFailed:
		sh.log.WarnContext(ctx, "reading the kernel entries for the host file failed",
			slog.String(logattr.ErrorType, logattr.ErrorTypePlatform), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	case core.ReportPathFailed:
		errType := logattr.ErrorTypePlatform
		if e.Step == reconcile.StepCommit {
			errType = logattr.ErrorTypeAddressBook
		}
		sh.log.WarnContext(ctx, "DNS report got no ack",
			slog.String(logattr.ErrorType, errType), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	case core.RepairPlanned:
		// The Digest does not tell which part of the firewall changed, so
		// the event does not tell it either. The convergence reads it.
		sh.log.LogAttrs(ctx, slog.LevelInfo, "firewall changed outside ifbound",
			slog.Int64(logattr.BackoffMS, e.Wait.Milliseconds()))
	case core.WatchFailing:
		sh.log.WarnContext(ctx, "watch of the firewall failed",
			slog.String(logattr.ErrorType, logattr.ErrorTypePlatform), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	case core.ProbeFailing:
		sh.log.WarnContext(ctx, "probe failed", slog.String(logattr.ProbeDomain, e.Domain.String()),
			slog.String(logattr.ErrorType, logattr.ErrorTypeProbe), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	default:
		panic(fmt.Sprintf("daemon: unknown out effect %T", e))
	}
}

// logPass writes the event of one convergence pass. A failure is a
// warning when it starts or changes, and debug while the same failure
// repeats: the self-heal starts one pass every SelfHealInterval, and the
// state changed event shows the recovery. A pass that wrote to the
// platform is info, and a pass that found nothing to do is debug.
func (sh *shell) logPass(ctx context.Context, e core.PassEnded) {
	attrs := []slog.Attr{
		slog.String(logattr.ConvergeTrigger, e.Trigger),
		slog.Int(logattr.ConvergeWrites, e.Writes),
		slog.Int64(logattr.ConvergeDurationMS, e.Took.Milliseconds()),
		slog.String(logattr.EnforcementState, core.PhaseOf(sh.core).Lifecycle.String()),
	}
	level := slog.LevelDebug
	switch {
	case e.Err != nil:
		if !e.Repeated {
			level = slog.LevelWarn
		}
		attrs = append(attrs, slog.String(logattr.ErrorType, e.ErrType), slog.String(logattr.ExceptionMessage, e.Err.Error()))
	case e.Writes > 0:
		level = slog.LevelInfo
	}
	sh.log.LogAttrs(ctx, level, "convergence", attrs...)
}

// armWake sets t to the time at which core wants a Tick, or stops it
// when nothing is due.
func (sh *shell) armWake(t *time.Timer) {
	at, ok := core.NextWake(sh.core)
	if !ok {
		t.Stop()
		return
	}
	t.Reset(time.Until(at))
}
