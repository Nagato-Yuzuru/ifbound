package core

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/Nagato-Yuzuru/ifbound/internal/configstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

var (
	digestA = configstore.Digest{1}
	digestB = configstore.Digest{2}
)

// applied returns a state that runs the configuration of scoped(nil,
// nil) with digestA, after one good pass.
func applied(t *testing.T) State {
	t.Helper()
	s, _ := shell{}.drain(New(t0, false), ConfigRead{At: t0, Config: scoped(nil, nil), Digest: digestA})
	return shell{}.pass(s, t0, reconcile.Report{Installed: "r1"}, nil)
}

// stored is the result of a good store of the Apply id with digestB.
func stored(id ApplyID, err error) ConfigStored {
	return ConfigStored{At: t0, ID: id, Config: scoped([]string{"alice"}, nil), Digest: digestB, Err: err}
}

func digestOf(s State) configstore.Digest {
	c, _ := s.Config().(Configured)
	return c.Active.Digest
}

// An Apply starts with the store of its configuration.
func TestApplyAskedStoresTheConfiguration(t *testing.T) {
	_, effects := Step(applied(t), ApplyAsked{At: t0, ID: 7})
	if len(effects) != 1 || effects[0] != (StoreConfig{ID: 7}) {
		t.Errorf("ApplyAsked gave %v, want one StoreConfig for the Apply 7", effects)
	}
}

// A store that changed nothing ends the Apply at once, and the state
// keeps its configuration.
func TestARefusedStoreEndsTheApplyAndChangesNothing(t *testing.T) {
	_, invalid := policy.ParseBytes([]byte("[[policy]]\nname = 1\n"))
	if _, ok := errors.AsType[*policy.FieldError](invalid); !ok {
		t.Fatalf("the parse error %v is no *policy.FieldError", invalid)
	}
	for _, c := range []struct {
		err     error
		errType string
	}{
		{invalid, logattr.ErrorTypeConfigInvalid},
		{errors.New("disk full"), logattr.ErrorTypeConfigFile},
	} {
		before := applied(t)
		s, effects := Step(before, ConfigStored{At: t0, ID: 7, Err: c.err})
		want := ApplyDone{ID: 7, Err: c.err, ErrType: c.errType, Previous: digestA, HadConfig: true}
		if got := only[ApplyDone](t, effects); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: ApplyDone = %+v, want %+v", c.errType, got, want)
		}
		if len(effects) != 1 || !reflect.DeepEqual(s, before) {
			t.Errorf("%s: the refused store changed the state or gave more effects: %v", c.errType, effects)
		}
	}
}

// A good store makes the configuration the active one and asks for a
// pass. The Apply ends in the Converged step of that pass, after
// PassEnded. A store that is not durable applies too, and the Apply
// then ends with its error.
func TestAGoodStoreEndsTheApplyAfterItsConvergence(t *testing.T) {
	notDurable := fmt.Errorf("store config: %w: injected", configstore.ErrNotDurable)
	for _, c := range []struct {
		name    string
		err     error
		errType string
	}{
		{"durable", nil, ""},
		{"not durable", notDurable, logattr.ErrorTypeConfigNotDurable},
	} {
		s, effects := Step(applied(t), stored(7, c.err))
		if countOf[ApplyDone](effects) != 0 || effects[len(effects)-1] != (Converge{Trigger: logattr.TriggerConfig}) {
			t.Errorf("%s: the store step gave %v, want no ApplyDone and Converge config last", c.name, effects)
		}
		if got := digestOf(s); got != digestB {
			t.Errorf("%s: active digest %v after the store, want the stored one", c.name, got)
		}
		s, effects = shell{}.drain(s, PassStarted{At: t0})
		if n := countOf[ApplyDone](effects); n != 0 {
			t.Errorf("%s: the PassStarted drain gave %d ApplyDone", c.name, n)
		}
		s, effects = Step(s, Converged{At: t0, Report: reconcile.Report{Installed: "r2"}})
		want := ApplyDone{ID: 7, Applied: true, Err: c.err, ErrType: c.errType, Previous: digestA, HadConfig: true}
		if got := only[ApplyDone](t, effects); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: ApplyDone = %+v, want %+v", c.name, got, want)
		}
		if _, last := effects[len(effects)-1].(ApplyDone); !last {
			t.Errorf("%s: Converged step %v, want ApplyDone last, after PassEnded", c.name, effects)
		}
		if _, effects = Step(s, Converged{At: t0}); countOf[ApplyDone](effects) != 0 {
			t.Errorf("%s: the Apply ended a second time: %v", c.name, effects)
		}
	}
}

// The first configuration of a daemon can come from an Apply: the Apply
// then has no previous configuration.
func TestApplyGivesADaemonItsFirstConfiguration(t *testing.T) {
	s, _ := Step(New(t0, false), ConfigRead{At: t0, Err: errLoad})
	s, effects := Step(s, stored(1, nil))
	only[Converge](t, effects)
	s, _ = shell{}.drain(s, PassStarted{At: t0})
	_, effects = Step(s, Converged{At: t0, Report: reconcile.Report{Installed: "r1"}})
	if got, want := only[ApplyDone](t, effects), (ApplyDone{ID: 1, Applied: true}); !reflect.DeepEqual(got, want) {
		t.Errorf("ApplyDone = %+v, want %+v", got, want)
	}
}

// Each Apply that waits ends with the same convergence, in the order of
// the stores.
func TestApplyDoneKeepsTheOrderOfTheStores(t *testing.T) {
	s, _ := Step(applied(t), stored(1, nil))
	s, _ = Step(s, ConfigStored{At: t0, ID: 2, Config: scoped(nil, nil), Digest: digestA})
	s, _ = shell{}.drain(s, PassStarted{At: t0})
	_, effects := Step(s, Converged{At: t0, Report: reconcile.Report{Installed: "r1"}})
	var ids []ApplyID
	for _, e := range effects {
		if d, ok := e.(ApplyDone); ok {
			if !d.Applied {
				t.Errorf("ApplyDone %+v, want applied", d)
			}
			ids = append(ids, d.ID)
		}
	}
	if !reflect.DeepEqual(ids, []ApplyID{1, 2}) {
		t.Errorf("ApplyDone IDs = %v, want 1 then 2", ids)
	}
}

// An Apply that waits for its convergence when the daemon stops ends
// with ErrStopped.
func TestStoppedEndsAnApplyThatWaits(t *testing.T) {
	s, _ := Step(applied(t), stored(7, nil))
	_, effects := Step(s, Stopped{At: t0})
	want := ApplyDone{ID: 7, Err: ErrStopped, ErrType: logattr.ErrorTypeStopped, Previous: digestA, HadConfig: true}
	if got := only[ApplyDone](t, effects); !reflect.DeepEqual(got, want) {
		t.Errorf("ApplyDone = %+v, want %+v", got, want)
	}
	if _, last := effects[len(effects)-1].(CloseBook); !last {
		t.Errorf("Stopped gave %v, want CloseBook last", effects)
	}
}
