package core

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

// only returns the one effect of the type T in effects.
func only[T Effect](t *testing.T, effects []Effect) T {
	t.Helper()
	var found []T
	for _, e := range effects {
		if v, ok := e.(T); ok {
			found = append(found, v)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d effects of the type %T in %v, want 1", len(found), *new(T), effects)
	}
	return found[0]
}

// runPass runs the pass that waits in s from began to done, and returns
// the state and the PassEnded of the pass.
func runPass(t *testing.T, sh shell, s State, began, done time.Time, rep reconcile.Report, err error) (State, PassEnded) {
	t.Helper()
	s, _ = sh.drain(s, PassStarted{At: began})
	s, effects := sh.drain(s, Converged{At: done, Report: rep, Err: err})
	return s, only[PassEnded](t, effects)
}

// PassEnded has the trigger of the Converge of its pass and the time of
// the pass. A failure is Repeated only when the pass before failed with
// the same error.
func TestPassEndedTellsTheTriggerTheTimeAndARepeatedFailure(t *testing.T) {
	s, _ := shell{}.drain(New(t0, false), ConfigRead{At: t0, Config: scoped(nil, nil)})
	heal := func(n int) time.Time { return at(time.Duration(n) * SelfHealInterval) }

	s, end := runPass(t, shell{}, s, t0, at(2*time.Second), reconcile.Report{}, errLoad)
	want := PassEnded{Trigger: logattr.TriggerStart, Took: 2 * time.Second, ErrType: logattr.ErrorTypePlatform, Err: errLoad}
	if end != want {
		t.Errorf("first pass: %+v, want %+v", end, want)
	}
	if got := PassErr(s); got != errLoad { //nolint:errorlint // the same value, not a chain
		t.Errorf("PassErr = %v, want the error of the pass", got)
	}

	for i, c := range []struct {
		err      error
		writes   int
		repeated bool
	}{
		{errLoad, 0, true},
		{nil, 3, false},
		{errLoad, 0, false},
	} {
		var effects []Effect
		s, effects = Step(s, Tick{At: heal(i + 1)})
		if got := only[Converge](t, effects); got.Trigger != logattr.TriggerSelfHeal {
			t.Fatalf("self-heal %d: %+v, want the trigger self_heal", i, got)
		}
		s, end = runPass(t, shell{}, s, heal(i+1), heal(i+1), reconcile.Report{Installed: "r1", Writes: c.writes}, c.err)
		if end.Trigger != logattr.TriggerSelfHeal || end.Writes != c.writes || end.Repeated != c.repeated || (end.Err == nil) != (c.err == nil) {
			t.Errorf("self-heal %d: %+v, want writes %d, repeated %v, error %v", i, end, c.writes, c.repeated, c.err)
		}
	}
}

// The error of a book that does not load comes first in the error of
// the pass, and it alone has the error.type snapshot.
func TestPassEndedHasTheBookError(t *testing.T) {
	unloadable := shell{open: func(OpenBook) BookOpened { return BookOpened{At: t0, Err: errLoad} }}
	errPass := errors.New("pass failed")
	for _, c := range []struct {
		err     error
		errType string
	}{
		{nil, logattr.ErrorTypeSnapshot},
		{errPass, logattr.ErrorTypePlatform},
	} {
		s, _ := unloadable.drain(State{}, ConfigRead{At: t0, Config: scoped(nil, nil)})
		_, end := runPass(t, unloadable, s, t0, t0, reconcile.Report{}, c.err)
		if end.ErrType != c.errType || !errors.Is(end.Err, errLoad) || (c.err != nil && !errors.Is(end.Err, c.err)) {
			t.Errorf("pass error %v: PassEnded %+v, want the type %q with the book error", c.err, end, c.errType)
		}
	}
}

// A pass covers each trigger from its Converge to its Converged: Step
// asks for no second pass. A trigger of the Converged step itself asks
// for the next pass.
func TestAPassCoversTheTriggersBeforeItsEnd(t *testing.T) {
	began := at(time.Minute)
	s, effects := Step(ready(t, shell{}), FirewallChanged{At: began})
	only[Converge](t, effects)

	s, effects = Step(s, failed(reconcile.StepTableAdd))
	if n := countOf[Converge](effects); n != 0 {
		t.Errorf("a trigger while a Converge waits gave %d Converge", n)
	}
	// The interface debounce ends in the PassStarted step.
	s, _ = Step(s, InterfacesChanged{At: began})
	s, effects = shell{}.drain(s, PassStarted{At: began.Add(InterfaceDebounce)})
	if n := countOf[Converge](effects); n != 0 {
		t.Errorf("a timer in the PassStarted drain gave %d Converge", n)
	}
	// The next debounce ends in the Converged step.
	s, _ = Step(s, InterfacesChanged{At: began.Add(InterfaceDebounce)})
	_, effects = shell{}.drain(s, Converged{At: began.Add(2 * InterfaceDebounce), Report: reconcile.Report{Installed: "r1"}})
	if got := effects[len(effects)-1]; got != (Converge{Trigger: logattr.TriggerInterfaces}) {
		t.Errorf("a timer in the Converged step: last effect %v, want Converge interfaces", got)
	}
}

// PhaseChanged comes once for each change of the phase. No Step of a
// pass gives it but the Converged one, where it comes before PassEnded.
func TestPhaseChangedComesOncePerChangeAndNotInsideAPass(t *testing.T) {
	unloadable := shell{open: func(OpenBook) BookOpened { return BookOpened{At: t0, Err: errLoad} }}
	s, effects := Step(New(t0, false), ConfigRead{At: t0, Config: scoped(nil, nil)})
	if got := only[PhaseChanged](t, effects).Phase; got.Lifecycle != Unenforced {
		t.Errorf("after a configuration read: phase %+v, want Unenforced", got)
	}
	if i := slices.Index(effects, Effect(Converge{Trigger: logattr.TriggerStart})); i != len(effects)-1 {
		t.Errorf("effects %v: want Converge last, after PhaseChanged", effects)
	}
	s = unloadable.pass(s, t0, reconcile.Report{}, nil)
	told := PhaseOf(s)

	// The book loads in the PassStarted drain of the next pass, so the
	// phase changes inside that pass.
	s, _ = Step(s, Tick{At: at(SelfHealInterval)})
	s, effects = shell{}.drain(s, PassStarted{At: at(SelfHealInterval)})
	if slices.Equal(PhaseOf(s).Reasons, told.Reasons) || countOf[PhaseChanged](effects) != 0 {
		t.Errorf("PassStarted drain: phase %+v with %d PhaseChanged, want a new phase and none", PhaseOf(s), countOf[PhaseChanged](effects))
	}

	s, effects = Step(s, Converged{At: at(SelfHealInterval), Report: reconcile.Report{Installed: "r1", Narrowed: []policy.Name{"web"}}})
	changed := slices.IndexFunc(effects, func(e Effect) bool { _, ok := e.(PhaseChanged); return ok })
	ended := slices.IndexFunc(effects, func(e Effect) bool { _, ok := e.(PassEnded); return ok })
	if changed < 0 || ended < changed {
		t.Errorf("Converged step %v: PhaseChanged at %d, PassEnded at %d; want PhaseChanged first", effects, changed, ended)
	}
	if got := only[StatesEnded](t, effects); got.Cause != logattr.StatesCauseNarrowed || !slices.Equal(got.Policies, []policy.Name{"web"}) {
		t.Errorf("StatesEnded = %+v, want narrowed for web", got)
	}

	if _, effects = Step(s, InterfacesChanged{At: at(SelfHealInterval + time.Second)}); countOf[PhaseChanged](effects) != 0 {
		t.Errorf("a Step that keeps the phase gave %v", effects)
	}
}
