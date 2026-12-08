package daemon_test

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/daemon"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
)

const notConnected = "ifbound-dns not connected"

// configIPOnly lists no name, so it has no probe target.
const configIPOnly = header + `
[[policy]]
name = "ips"
to = ["192.0.2.10", "198.51.100.0/24"]
only_via = ["en0"]
`

func notConnectedReason(st daemon.Status) bool {
	return slices.ContainsFunc(st.Reasons, func(r string) bool { return strings.HasPrefix(r, notConnected) })
}

// startDNSDown starts a daemon on cfgText while ifbound-dns is not
// connected.
func startDNSDown(t *testing.T, cfgText string) *harness {
	t.Helper()
	s := newSpec(t, cfgText)
	s.dns.down.Store(true)
	return launch(t, s)
}

// Until a probe reaches ifbound-dns, the state is Degraded, also before
// the first probe ends.
func TestStateIsDegradedBeforeTheFirstProbePasses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDNSDown(t, configV1)
		defer h.stop()
		time.Sleep(daemon.ProbeBudget / 2)
		if st := h.status(); st.State != daemon.StateDegraded || !notConnectedReason(st) {
			t.Errorf("no probe passed yet: status = %v %q, want degraded with %q", st.State, st.Reasons, notConnected)
		}
	})
}

// While the probes fail, the state is Degraded and reports get an ack.
// A probe that fails tries again after ProbeRetryMax at the latest. A
// probe that passed runs again after ProbeBackstop, and so finds a path
// that broke with no change that a convergence reads.
func TestProbesFollowTheResolverPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDNSDown(t, configV1)
		defer h.stop()

		time.Sleep(daemon.ProbeBudget + time.Second)
		for i := range 4 {
			st := h.status()
			if st.State != daemon.StateDegraded || !notConnectedReason(st) {
				t.Fatalf("pass %d: status = %v %q, want degraded with %q", i, st.State, st.Reasons, notConnected)
			}
			// The problem does not void enforcement: reports are acked.
			if ack, err := h.d.Observe(t.Context(), obs("example.com", "192.0.2.1")); err != nil || !ack.Protected {
				t.Fatalf("pass %d: ack %+v, err %v; want a protected ack", i, ack, err)
			}
			heal()
		}

		h.spec.dns.down.Store(false)
		time.Sleep(daemon.ProbeRetryMax + daemon.ProbeBudget)
		h.wantState(daemon.StateReady)

		h.spec.dns.down.Store(true)
		time.Sleep(daemon.ProbeBackstop + daemon.ProbeBudget + time.Second)
		if st := h.status(); st.State != daemon.StateDegraded || !notConnectedReason(st) {
			t.Errorf("after the backstop probe failed: status = %v %q, want degraded with %q", st.State, st.Reasons, notConnected)
		}
	})
}

// A probe follows the write that repairs a resolver entry at once. It
// does not wait for the retry wait of the probes that failed before. The
// state is Ready one self-heal after the fault clears.
func TestProbeFollowsTheWriteThatRepairsAnEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDNSDown(t, configV1)
		defer h.stop()
		// The probes fail until the retry wait is ProbeRetryMax.
		time.Sleep(4 * daemon.ProbeRetryMax)
		if st := h.status(); st.State != daemon.StateDegraded || !notConnectedReason(st) {
			t.Fatalf("precondition: status = %v %q, want degraded with %q", st.State, st.Reasons, notConnected)
		}

		for _, name := range []string{"ads.example", "example.com", "example.net"} {
			d, err := policy.ParseDomain(name)
			if err != nil {
				t.Fatal(err)
			}
			h.world.RemoveResolverEntry(d)
		}
		h.spec.dns.down.Store(false)
		heal()
		h.wantState(daemon.StateReady)
	})
}

// A new configuration starts new probes: after an Apply, the state is
// Degraded until the probes pass under the new configuration.
func TestProbesRunAgainForANewConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, configV1)
		defer h.stop()
		h.wantState(daemon.StateReady)
		h.spec.dns.down.Store(true)
		if _, err := h.d.Apply(t.Context(), []byte(configV2)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(daemon.ProbeBudget + time.Second)
		if st := h.status(); st.State != daemon.StateDegraded || !notConnectedReason(st) {
			t.Fatalf("after Apply without ifbound-dns: status = %v %q, want degraded", st.State, st.Reasons)
		}
		h.spec.dns.down.Store(false)
		time.Sleep(daemon.ProbeRetryMax + daemon.ProbeBudget)
		h.wantState(daemon.StateReady)
	})
}

// A configuration without names sends no query to ifbound-dns, so there
// is no probe and no reason.
func TestConfigWithoutNamesHasNoProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDNSDown(t, configIPOnly)
		defer h.stop()
		for range 3 {
			heal()
		}
		h.wantState(daemon.StateReady)
	})
}

// An Apply of a configuration without names ends the probes of the
// configuration before it, and so their reasons.
func TestApplyWithoutNamesEndsTheProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDNSDown(t, configV1)
		defer h.stop()
		time.Sleep(daemon.ProbeBudget + time.Second)
		if st := h.status(); !notConnectedReason(st) {
			t.Fatalf("precondition: status = %v %q, want %q", st.State, st.Reasons, notConnected)
		}
		st, err := h.d.Apply(t.Context(), []byte(configIPOnly))
		if err != nil {
			t.Fatal(err)
		}
		if st.State != daemon.StateReady {
			t.Errorf("Apply of a configuration without names: status = %v %q, want ready", st.State, st.Reasons)
		}
		for range 3 {
			heal()
		}
		h.wantState(daemon.StateReady)
	})
}
