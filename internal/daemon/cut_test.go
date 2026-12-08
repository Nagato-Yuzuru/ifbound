package daemon_test

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/daemon"
	"github.com/Nagato-Yuzuru/ifbound/internal/ipc"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile/reconciletest"
)

// TestCutAfterEachEffectLosesNoAcknowledgedAddress ends the loop of a
// daemon right after each effect of a scenario in turn, as a crash of
// the process does: a start, reports, an interface change, an Apply,
// reports after it, and a self-heal. A second daemon then starts on the
// same platform, address book, and stored configuration. It must reach
// StateReady with the ruleset of the stored configuration, and each
// acknowledged address of a policy of that configuration must be in its
// table. After every platform write of both daemons, checkAcked holds.
//
// The fault test in crash_test.go cuts inside a convergence, at each
// platform write, and it covers an expiry that removes entries. This
// test cuts between the effects: it covers the book effects, the store
// of an Apply, and the steps between them.
func TestCutAfterEachEffectLosesNoAcknowledgedAddress(t *testing.T) {
	var total int
	synctest.Test(t, func(t *testing.T) { total, _ = cutScenario(t, 0) })
	after := make(map[string]int)
	for n := 1; n <= total; n++ {
		t.Run(fmt.Sprintf("after effect %d", n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if _, effect := cutScenario(t, n); effect != "" {
					after[effect]++
				}
			})
		})
	}
	// The effects that change what a restart finds: the stored
	// configuration, the book, and the platform.
	for _, effect := range []string{
		"core.LoadConfig", "core.OpenBook", "core.AdoptBook", "core.ExpireBook", "core.PruneBook",
		"core.StoreConfig", "core.Converge",
	} {
		if after[effect] == 0 {
			t.Errorf("no cut came after a %s: the scenario with %d effects no longer covers it (cuts: %v)", effect, total, after)
		}
	}
}

// cutScenario runs the scenario on a daemon whose loop ends after its
// effect number cutAt, and then checks a second daemon. A cutAt of 0
// cuts nothing. It returns the number of effects of the first daemon,
// and the type of the effect that the cut came after, or "" without a
// cut.
func cutScenario(t *testing.T, cutAt int) (effects int, after string) {
	spec := newSpec(t, configV1)
	acks := newAckLog(time.Hour)
	spec.world.SetAfterWrite(func() { checkAcked(t, spec.world, acks) })

	var cut *daemon.Cut
	first := spec
	first.run = (*daemon.Daemon).RunToCut
	a := launchHook(t, first, func(d *daemon.Daemon) { cut = d.CutAfterEffect(cutAt) })
	// A process that died takes no request.
	dead := func() bool {
		synctest.Wait()
		return cut.Fired()
	}
	report := func(name policy.Name, o ipc.Observation) {
		if dead() {
			return
		}
		// The loop can end while the report waits for its next gate.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := a.d.Observe(ctx, o); err == nil {
			acks.add(name, o)
		}
	}

	report("web", obs("www.example.net", "203.0.113.1", "203.0.113.2"))
	report("ads", obs("x.ads.example", "3fff::1"))
	spec.inv.Set(en0, utun0)
	time.Sleep(daemon.InterfaceDebounce)
	if !dead() {
		// The Apply removes ads: its table can go at any write from now.
		acks.remove("ads")
		_, _ = a.d.Apply(t.Context(), []byte(configV2)) //nolint:errcheck // the cut can end the Apply
	}
	report("mail", obs("mail.example.org", "192.0.2.25"))
	report("web", obs("example.com", "203.0.113.3"))
	heal()

	effects = cut.Effects()
	if cut.Fired() {
		after = cut.After()
	} else if cutAt > 0 {
		t.Logf("the first daemon ran %d effects: no cut after effect %d", effects, cutAt)
	}
	a.stop()
	cut.Release()

	b := launch(t, spec)
	defer b.stop()
	b.wantState(daemon.StateReady)
	checkAfterCut(t, spec, acks)
	return effects, after
}

// checkAfterCut checks the platform after the restart: the loaded
// ruleset is the one of the stored configuration, and the table of each
// of its policies holds the destinations of the policy and each
// acknowledged address that did not expire.
func checkAfterCut(t *testing.T, spec harnessSpec, acks *ackLog) {
	t.Helper()
	text, err := os.ReadFile(spec.store)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, string(text))
	tables := spec.world.Tables()
	static := staticEntries()
	live := acks.live(time.Now())
	for _, p := range cfg.Policies {
		for _, e := range append(slices.Clone(static[p.Name]), live[p.Name]...) {
			if !slices.Contains(tables[p.Name], e) {
				t.Errorf("table %s lacks %v after the restart", p.Name, e)
			}
		}
	}
	rs, err := reconciletest.Compiler{}.Compile(cfg.Policies, []reconcile.Interface{en0, utun0}, reconcile.Accounts{})
	if err != nil {
		t.Fatal(err)
	}
	if spec.world.Ruleset().ID() != rs.ID() {
		t.Error("the loaded ruleset is not the one of the stored configuration after the restart")
	}
}
