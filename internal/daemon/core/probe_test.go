package core

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

// namesConfig returns a configuration with one policy for the names.
func namesConfig(names ...string) policy.Config {
	text := `
[dns]
listen = "127.0.0.1:53553"
upstream = ["tls://1.1.1.1@cloudflare-dns.com"]
[addrbook]
retain = "1h"
[[policy]]
name = "web"
to = [` + quoted(names) + `]
deny_via = ["en1"]
`
	cfg, err := policy.ParseBytes([]byte(text))
	if err != nil {
		panic(err)
	}
	return cfg
}

func domain(s string) policy.Domain {
	d, err := policy.ParseDomain(s)
	if err != nil {
		panic(err)
	}
	return d
}

func domains(names ...string) []policy.Domain {
	out := make([]policy.Domain, len(names))
	for i, n := range names {
		out[i] = domain(n)
	}
	return out
}

// started returns the StartProbe effects of effects.
func started(effects []Effect) []StartProbe {
	var out []StartProbe
	for _, e := range effects {
		if p, ok := e.(StartProbe); ok {
			out = append(out, p)
		}
	}
	return out
}

// TestStepProbeModel gives Step random sequences of configuration
// reads, convergences with random resolver reports, probe results, and
// ticks. The model knows, from the events alone, the targets, the
// epoch, and the earliest time of the next probe of each target. After
// each drain, it checks:
//
//   - a probe starts only for a target, only after a convergence of
//     the configuration, and never while the probe of that target is in
//     flight;
//   - at most ProbeConcurrency probes are in flight;
//   - no probe starts before its time: ProbeBackstop after a pass in
//     the current epoch, and the retry wait after a failure in it. The
//     wait is ProbeRetryMin, and doubles for each failure in a row up to
//     ProbeRetryMax. So a convergence with the same digest and no write
//     starts no probe;
//   - a new epoch (a good configuration read, a resolver write, another
//     resolver digest that does not follow a write) makes each target
//     due: below the bound, each
//     target that is not in flight has a time after now;
//   - NextWake is not after the earliest time of a target that can
//     start;
//   - the Problems name exactly the targets whose last probe failed and
//     the targets with no result. A new epoch does not hide a result.
func TestStepProbeModel(t *testing.T) {
	for seed := range uint64(300) {
		m := newProbeModel(seed)
		for i := range 400 {
			if err := m.next(); err != nil {
				t.Fatalf("seed %d, event %d: %v", seed, i, err)
			}
		}
	}
}

type modelTarget struct {
	// flight is the ID of the probe in flight, or 0.
	flight ReqID
	// flightEpoch is the epoch at the start of that probe.
	flightEpoch uint64
	// notBefore is the earliest time of the next probe.
	notBefore time.Time
	wait      time.Duration
	// result is "" before the first result, and then "pass" or "fail".
	result string
}

type probeModel struct {
	rng *rand.Rand
	s   State
	now time.Time

	configured bool
	// converged is true after a convergence of the configuration.
	converged bool
	apexes    []policy.Domain
	shadowed  []policy.Domain
	digest    string
	wrote     bool
	epoch     uint64
	targets   map[policy.Domain]*modelTarget
	// flights maps each probe in flight to its domain, also a probe
	// whose target left the set.
	flights map[ReqID]policy.Domain
}

func newProbeModel(seed uint64) *probeModel {
	return &probeModel{
		rng: rand.New(rand.NewPCG(seed, 3)), now: t0, s: New(t0, false),
		targets: map[policy.Domain]*modelTarget{}, flights: map[ReqID]policy.Domain{},
	}
}

var modelNames = [][]string{
	{"example.com"},
	{"example.com", "*.example.net", "a.example.org"},
	{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test"},
	{"192.0.2.10"},
}

func (m *probeModel) next() error {
	m.now = m.now.Add(time.Duration(m.rng.IntN(3000)) * time.Millisecond)
	var ev Event
	switch k := m.rng.IntN(12); {
	case k < 1 || !m.configured:
		ev = m.configRead()
	case k < 4:
		ev = m.convergence()
	case k < 9 && len(m.flights) > 0:
		ev = m.result()
	default:
		if next, ok := NextWake(m.s); ok && m.rng.IntN(2) == 0 && next.After(m.now) {
			m.now = next
		}
		ev = Tick{At: m.now}
	}
	var effects []Effect
	m.s, effects = shell{}.drain(m.s, ev)
	if err := m.starts(started(effects)); err != nil {
		return fmt.Errorf("after %T: %w", ev, err)
	}
	if err := m.checkDue(); err != nil {
		return fmt.Errorf("after %T: %w", ev, err)
	}
	if err := m.checkProblems(); err != nil {
		return fmt.Errorf("after %T: %w", ev, err)
	}
	return nil
}

// configRead returns a good read of a random configuration.
func (m *probeModel) configRead() Event {
	names := modelNames[m.rng.IntN(len(modelNames))]
	m.configured, m.converged = true, false
	m.apexes = nil
	for _, n := range names {
		if d, err := policy.ParseDomain(strings.TrimPrefix(n, "*.")); err == nil {
			m.apexes = append(m.apexes, d)
		}
	}
	m.retarget()
	m.newEpoch()
	return ConfigRead{At: m.now, Config: namesConfig(names...)}
}

// convergence returns a convergence with a random resolver report. One
// report in five is of a failed resolver read.
func (m *probeModel) convergence() Event {
	var r reconcile.ResolverReport
	if m.rng.IntN(5) > 0 {
		r.Digest = []string{"d1", "d2"}[m.rng.IntN(2)]
		r.Wrote = m.rng.IntN(4) == 0
		if m.rng.IntN(3) == 0 {
			r.Shadowed = domains("corp.example.com")
		}
		changed := r.Wrote || r.Digest != m.digest && !m.wrote
		m.digest, m.wrote, m.shadowed = r.Digest, r.Wrote, r.Shadowed
		m.retarget()
		if changed {
			m.newEpoch()
		}
	}
	m.converged = true
	return Converged{At: m.now, Report: reconcile.Report{Installed: "r1", Resolver: r}}
}

// result returns a random result of a random probe in flight.
func (m *probeModel) result() Event {
	ids := make([]ReqID, 0, len(m.flights))
	for id := range m.flights {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	id := ids[m.rng.IntN(len(ids))]
	res := ProbeDone{At: m.now, ID: id, Domain: m.flights[id]}
	if m.rng.IntN(2) == 0 {
		res.Err = errModel
	}
	m.done(res)
	return res
}

// retarget makes the targets the apexes and the shadowed domains. A
// target that stays keeps what the model knows of it.
func (m *probeModel) retarget() {
	next := map[policy.Domain]*modelTarget{}
	for _, d := range slices.Concat(m.apexes, m.shadowed) {
		if t, ok := m.targets[d]; ok {
			next[d] = t
			continue
		}
		next[d] = &modelTarget{}
	}
	m.targets = next
}

func (m *probeModel) newEpoch() {
	m.epoch++
	for _, t := range m.targets {
		t.notBefore, t.wait = time.Time{}, 0
	}
}

// done takes the result of a probe in flight.
func (m *probeModel) done(res ProbeDone) {
	delete(m.flights, res.ID)
	t, ok := m.targets[res.Domain]
	if !ok || t.flight != res.ID {
		return // the target left the set during the flight
	}
	t.flight = 0
	t.result = "pass"
	if res.Err != nil {
		t.result = "fail"
	}
	switch {
	case t.flightEpoch != m.epoch:
		t.notBefore, t.wait = time.Time{}, 0
	case res.Err == nil:
		t.notBefore, t.wait = m.now.Add(ProbeBackstop), 0
	default:
		t.wait = min(max(t.wait*2, ProbeRetryMin), ProbeRetryMax)
		t.notBefore = m.now.Add(t.wait)
	}
}

// starts takes the probes that the drain started.
func (m *probeModel) starts(probes []StartProbe) error {
	for _, p := range probes {
		t, ok := m.targets[p.Domain]
		switch {
		case !m.converged:
			return fmt.Errorf("the probe %v starts before a convergence of the configuration", p)
		case !ok:
			return fmt.Errorf("the probe %v is for no target", p)
		case t.flight != 0:
			return fmt.Errorf("the probe %v starts while the probe %d of its target is in flight", p, t.flight)
		case m.now.Before(t.notBefore):
			return fmt.Errorf("the probe %v starts at %v, before its time %v (wait %v)", p, m.now, t.notBefore, t.wait)
		}
		if _, dup := m.flights[p.ID]; dup {
			return fmt.Errorf("the probe %v uses the ID of a probe in flight", p)
		}
		t.flight, t.flightEpoch = p.ID, m.epoch
		m.flights[p.ID] = p.Domain
	}
	if len(m.flights) > ProbeConcurrency {
		return fmt.Errorf("%d probes are in flight, the bound is %d", len(m.flights), ProbeConcurrency)
	}
	return nil
}

// checkDue checks, after a drain, that each due probe started, and that
// NextWake covers the next one.
func (m *probeModel) checkDue() error {
	if !m.converged || len(m.flights) >= ProbeConcurrency {
		return nil
	}
	var earliest time.Time
	for d, t := range m.targets {
		if t.flight != 0 {
			continue
		}
		if !t.notBefore.After(m.now) {
			return fmt.Errorf("the target %v is due since %v, and %d probes are in flight, but its probe did not start", d, t.notBefore, len(m.flights))
		}
		if earliest.IsZero() || t.notBefore.Before(earliest) {
			earliest = t.notBefore
		}
	}
	if earliest.IsZero() {
		return nil
	}
	if wake, ok := NextWake(m.s); !ok || wake.After(earliest) {
		return fmt.Errorf("NextWake = %v, %v; the next probe is due at %v", wake, ok, earliest)
	}
	return nil
}

// checkProblems checks, after a drain, that the Problems name exactly
// the targets without a pass as their last result.
func (m *probeModel) checkProblems() error {
	problems := probeProblems(m.s)
	want := 0
	for d, t := range m.targets {
		if t.result == "pass" {
			continue
		}
		want++
		if !slices.ContainsFunc(problems, func(p reconcile.Problem) bool { return strings.Contains(p.Text, "below "+d.String()+" ") }) {
			return fmt.Errorf("no Problem names the target %v with the result %q: %v", d, t.result, problems)
		}
	}
	if len(problems) != want {
		return fmt.Errorf("%d probe Problems, want %d: %v", len(problems), want, problems)
	}
	return nil
}

// probing returns a configured state with one convergence, and the
// probes that the convergence started, one for each target.
func probing(t *testing.T, names ...string) (State, []StartProbe) {
	t.Helper()
	s, effects := shell{}.drain(New(t0, false), ConfigRead{At: t0, Config: namesConfig(names...)})
	if got := started(effects); len(got) != 0 {
		t.Fatalf("the configuration read started %v before its convergence", got)
	}
	s, _ = shell{}.drain(s, PassStarted{At: t0})
	s, effects = shell{}.drain(s, Converged{At: t0, Report: reconcile.Report{Installed: "r1", Resolver: reconcile.ResolverReport{Digest: "d1"}}})
	return s, started(effects)
}

// A failed probe of one target is a Degraded reason that names it, also
// when the probe of another target passes.
func TestFailedProbeNamesItsTarget(t *testing.T) {
	s, probes := probing(t, "example.com", "example.net")
	if len(probes) != 2 {
		t.Fatalf("probes %v, want one for each apex", probes)
	}
	s, _ = Step(s, ProbeDone{At: t0, ID: probes[0].ID, Domain: probes[0].Domain})
	s, effects := Step(s, ProbeDone{At: t0, ID: probes[1].ID, Domain: probes[1].Domain, Err: errModel})
	p := PhaseOf(s)
	if p.Lifecycle != Degraded || len(p.Reasons) != 1 || !strings.Contains(p.Reasons[0], "below example.net ") {
		t.Errorf("phase %v %q, want degraded with one reason that names example.net", p.Lifecycle, p.Reasons)
	}
	if n := countOf[ProbeFailing](effects); n != 1 {
		t.Errorf("%d ProbeFailing for the first failure, want 1: %v", n, effects)
	}
}

// warmUps returns the names of the WarmUp effects of effects, one list
// for each effect.
func warmUps(effects []Effect) [][]string {
	var out [][]string
	for _, e := range effects {
		w, ok := e.(WarmUp)
		if !ok {
			continue
		}
		names := make([]string, len(w.Names))
		for i, n := range w.Names {
			names[i] = n.String()
		}
		out = append(out, names)
	}
	return out
}

func wantWarmUps(t *testing.T, when string, effects []Effect, want ...[]string) {
	t.Helper()
	if got := warmUps(effects); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("%s: warm-ups %v, want %v", when, got, want)
	}
}

var resolverD1 = reconcile.Report{Installed: "r1", Resolver: reconcile.ResolverReport{Digest: "d1"}}

// A resolver write after a pass starts a new probe at once. Until its
// result comes, the pass of the older epoch still counts for the phase,
// which stays Ready. Each pass in a new epoch starts the warm-up of the
// names of its target once. The pass of a backstop probe starts none.
func TestResolverWriteStartsANewProbeAndKeepsTheOldResult(t *testing.T) {
	s, probes := probing(t, "example.com")
	s, effects := Step(s, ProbeDone{At: t0, ID: probes[0].ID, Domain: probes[0].Domain})
	if p := PhaseOf(s); p.Lifecycle != Ready {
		t.Fatalf("phase %v %q after the pass, want ready", p.Lifecycle, p.Reasons)
	}
	wantWarmUps(t, "the first pass", effects, []string{"example.com"})

	// The same digest and no write: no probe.
	same := Converged{At: at(time.Second), Report: resolverD1}
	s, effects = shell{}.drain(s, same)
	if got := started(effects); len(got) != 0 {
		t.Fatalf("a convergence with the same digest and no write started %v", got)
	}
	wantWarmUps(t, "a convergence with the same digest", effects)

	wrote := same
	wrote.Report.Resolver.Wrote = true
	s, effects = shell{}.drain(s, wrote)
	again := started(effects)
	if len(again) != 1 {
		t.Fatalf("a resolver write started %v, want one probe", again)
	}
	if p := PhaseOf(s); p.Lifecycle != Ready {
		t.Errorf("phase %v %q during the probe of the new epoch, want ready", p.Lifecycle, p.Reasons)
	}
	wantWarmUps(t, "the write, before the result of the new probe", effects)
	s, effects = Step(s, ProbeDone{At: at(time.Second), ID: again[0].ID, Domain: again[0].Domain})
	wantWarmUps(t, "the pass of the new epoch", effects, []string{"example.com"})

	s, effects = Step(s, Tick{At: at(time.Second + ProbeBackstop)})
	backstop := started(effects)
	if len(backstop) != 1 {
		t.Fatalf("the backstop started %v, want one probe", backstop)
	}
	_, effects = Step(s, ProbeDone{At: at(time.Second + ProbeBackstop), ID: backstop[0].ID, Domain: backstop[0].Domain})
	wantWarmUps(t, "the pass of the backstop probe", effects)
}

// A pass while the phase does not ack starts no warm-up: the reports of
// the lookups would get no ack. The warm-up starts when the phase acks.
// When the phase stops acking and acks again, the warm-up starts again.
func TestWarmUpWaitsForThePhaseToAck(t *testing.T) {
	s, _ := shell{}.drain(New(t0, false), ConfigRead{At: t0, Config: namesConfig("example.com")})
	s, _ = shell{}.drain(s, PassStarted{At: t0})
	notInstalled := resolverD1
	notInstalled.Installed = ""
	s, effects := shell{}.drain(s, Converged{At: t0, Report: notInstalled})
	probes := started(effects)
	if len(probes) != 1 {
		t.Fatalf("probes %v, want one", probes)
	}
	s, effects = Step(s, ProbeDone{At: t0, ID: probes[0].ID, Domain: probes[0].Domain})
	if PhaseOf(s).Acks() {
		t.Fatal("the phase acks without an installed ruleset")
	}
	wantWarmUps(t, "a pass while the phase does not ack", effects)

	s, effects = shell{}.drain(s, Converged{At: t0, Report: resolverD1})
	wantWarmUps(t, "the convergence that makes the phase ack", effects, []string{"example.com"})
	s, effects = shell{}.drain(s, Converged{At: t0, Report: resolverD1})
	wantWarmUps(t, "one more convergence", effects)

	s, effects = shell{}.drain(s, Converged{At: t0, Report: notInstalled})
	wantWarmUps(t, "the convergence that ends the acks", effects)
	_, effects = shell{}.drain(s, Converged{At: t0, Report: resolverD1})
	wantWarmUps(t, "the convergence that makes the phase ack again", effects, []string{"example.com"})
}

// After each failure, the next probe waits: 1 s, then twice the last
// wait, up to 30 s. NextWake gives the time of each one.
func TestProbeRetryWaitDoubles(t *testing.T) {
	s, probes := probing(t, "example.com")
	p := probes[0]
	now := t0
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		var effects []Effect
		s, effects = Step(s, ProbeDone{At: now, ID: p.ID, Domain: p.Domain, Err: errModel})
		if got := started(effects); len(got) != 0 {
			t.Fatalf("the failure at %v started %v at once", now.Sub(t0), got)
		}
		next := now.Add(want * time.Second)
		s, effects = Step(s, Tick{At: next.Add(-time.Millisecond)})
		if got := started(effects); len(got) != 0 {
			t.Fatalf("a probe started %v before the wait of %v s ended", got, want)
		}
		s, effects = Step(s, Tick{At: next})
		got := started(effects)
		if len(got) != 1 {
			t.Fatalf("after the wait of %v s: probes %v, want one", want, got)
		}
		p, now = got[0], next
	}
}

// A domain that the convergence reports as shadowed is a target of its
// own. Only its probe starts the warm-up of a name below it.
func TestShadowedDomainIsATarget(t *testing.T) {
	s, probes := probing(t, "*.example.com", "vpn.corp.example.com")
	if len(probes) != 1 {
		t.Fatalf("probes %v, want one for the apex example.com", probes)
	}
	s, effects := Step(s, ProbeDone{At: t0, ID: probes[0].ID, Domain: probes[0].Domain})
	wantWarmUps(t, "the pass of the apex", effects, []string{"example.com", "vpn.corp.example.com"})

	rep := reconcile.Report{Installed: "r1", Resolver: reconcile.ResolverReport{Digest: "d2", Shadowed: domains("corp.example.com")}}
	s, effects = shell{}.drain(s, Converged{At: t0, Report: rep})
	got := started(effects)
	if len(got) != 2 {
		t.Fatalf("probes %v, want one for the apex and one for the shadowed domain", got)
	}
	for _, p := range got {
		s, effects = Step(s, ProbeDone{At: t0, ID: p.ID, Domain: p.Domain})
		want := []string{"example.com"}
		if p.Domain == domain("corp.example.com") {
			want = []string{"vpn.corp.example.com"}
		}
		wantWarmUps(t, "the pass of "+p.Domain.String(), effects, want)
	}
}
