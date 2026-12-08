package core

import (
	"reflect"
	"testing"

	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

// The first event loads the stored configuration.
func TestStartedLoadsTheStoredConfiguration(t *testing.T) {
	_, effects := Step(New(t0, false), Started{At: t0})
	if len(effects) != 1 || effects[0] != (LoadConfig{}) {
		t.Errorf("Started gave %v, want one LoadConfig", effects)
	}
}

// Stopped closes the gate with ErrStopped and closes the book that the
// shell holds. The phase stays, and no later event changes the state.
func TestStoppedClosesTheGateAndTheBook(t *testing.T) {
	running, _ := Step(ready(t, shell{}), InterfacesChanged{At: t0})
	before := PhaseOf(running)
	// The interface debounce ends at the time of Stopped: it must not
	// ask for a pass.
	s, effects := Step(running, Stopped{At: at(InterfaceDebounce)})
	if len(effects) != 1 || effects[0] != (CloseBook{}) {
		t.Errorf("Stopped with the loaded book gave %v, want one CloseBook", effects)
	}
	if g := GateOf(s); g.State != (Closed{Err: ErrStopped}) || g.Matcher != nil {
		t.Errorf("gate after Stopped = %+v, want closed with ErrStopped and no matcher", g)
	}
	if got := PhaseOf(s); !reflect.DeepEqual(got, before) {
		t.Errorf("phase after Stopped = %+v, want %+v", got, before)
	}
	if at, ok := NextWake(s); ok {
		t.Errorf("NextWake after Stopped = %v, want none", at)
	}
	for _, ev := range []Event{
		Tick{At: at(2 * InterfaceDebounce)},
		ConfigRead{At: t0, Config: scoped(nil, nil)},
		failed(reconcile.StepRuleset),
		Stopped{At: t0},
	} {
		if got, effects := Step(s, ev); !reflect.DeepEqual(got, s) || len(effects) > 0 {
			t.Errorf("%T after Stopped changed the state or gave %v", ev, effects)
		}
	}
}

// Without an open book, Stopped has nothing to close.
func TestStoppedWithoutABookClosesNothing(t *testing.T) {
	unloadable := shell{open: func(OpenBook) BookOpened { return BookOpened{At: t0, Err: errLoad} }}
	configured, _ := unloadable.drain(State{}, ConfigRead{At: t0, Config: scoped(nil, nil)})
	for name, s := range map[string]State{
		"no configuration": New(t0, false),
		"book not loaded":  configured,
		"book unloadable":  unloadable.pass(configured, t0, reconcile.Report{}, nil),
	} {
		if _, effects := Step(s, Stopped{At: t0}); len(effects) > 0 {
			t.Errorf("%s: Stopped gave %v, want no effect", name, effects)
		}
	}
}
