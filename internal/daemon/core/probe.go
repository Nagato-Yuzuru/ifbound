package core

import (
	"slices"
	"strings"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

const (
	// ProbeConcurrency is the maximum number of probes in flight at one
	// time.
	ProbeConcurrency = 4
	// ProbeRetryMin is the wait before the next probe of a target after
	// its first failed probe in a row.
	ProbeRetryMin = 1 * time.Second
	// ProbeRetryMax is the longest wait before the next probe of a target
	// that fails. Each further failure doubles the wait up to this value.
	ProbeRetryMax = 30 * time.Second
	// ProbeBackstop is the wait before the next probe of a target after a
	// probe that passed. It finds a resolver path that broke with no
	// change that a convergence reads.
	ProbeBackstop = 60 * time.Second
)

// StartProbe starts one probe below Domain: the shell proves that the
// queries for the names below Domain go to ifbound-dns. Its result comes
// back as ProbeDone, after the budget of the shell at the latest.
type StartProbe struct {
	ID     ReqID
	Domain policy.Domain
}

func (StartProbe) isEffect() {}
func (StartProbe) isAsync()  {}

// ProbeDone is the result of the probe ID below Domain. Err is nil when
// ifbound-dns reported a probe name.
type ProbeDone struct {
	At     time.Time
	ID     ReqID
	Domain policy.Domain
	Err    error
}

func (e ProbeDone) at() time.Time { return e.At }

// ProbeFailing tells the log that the probes below Domain started to
// fail. A failure that repeats is not logged again until a probe passes.
type ProbeFailing struct {
	Domain policy.Domain
	Err    error
}

func (ProbeFailing) isEffect() {}
func (ProbeFailing) isOut()    {}

// probes is what Step knows of the resolver path of each target. A
// target is an apex of the configuration, or a domain that the last
// convergence reported as shadowed.
//
// The epoch counts the events that can change a resolver path: a new
// configuration, a convergence that read another resolver state, and a
// convergence that wrote or removed a resolver entry. A new epoch makes
// each target due at once, with no retry wait. The probes of a new
// configuration start after its first convergence. The result of an
// older epoch stays the result of its target until a newer one comes.
//
// A convergence that writes an entry reads the old state first, so the
// next convergence reads another digest. That digest starts no epoch:
// the write already started one. A change by another program between
// these two convergences then starts no epoch either. The backstop
// finds a path that such a change broke.
type probes struct {
	epoch uint64
	// digest is the resolver digest of the last convergence whose
	// resolver read was good, or "".
	digest string
	// wrote is true when that convergence wrote or removed a resolver
	// entry.
	wrote bool
	// shadowed is the shadowed domains of that convergence.
	shadowed []policy.Domain
	// targets is sorted by domain. Step replaces the slice and never
	// changes its elements in place.
	targets []probeTarget
	// orphans counts the probes in flight whose target left the set.
	orphans int
}

// probeTarget is one probe target.
type probeTarget struct {
	domain policy.Domain
	// obs holds the epoch of the last probe that passed.
	obs Observed[uint64]
	// flightEpoch is the epoch at the start of the probe in flight.
	flightEpoch uint64
	// due is the earliest time of the next probe.
	due time.Time
	// wait is the retry wait after the last failed probe, or zero.
	wait time.Duration
}

// retarget makes the target set the apexes of the configuration and the
// shadowed domains. A target that stays keeps its results. A new target
// is due at once.
func (s State) retarget() State {
	c, ok := s.Config().(Configured)
	if !ok {
		return s
	}
	domains := slices.Concat(c.Active.Apexes, s.probes.shadowed)
	slices.SortFunc(domains, compareDomains)
	domains = slices.Compact(domains)
	old := s.probes.targets
	next := make([]probeTarget, 0, len(domains))
	for _, d := range domains {
		if i, found := findTarget(old, d); found {
			next = append(next, old[i])
			continue
		}
		next = append(next, probeTarget{domain: d, due: s.now})
	}
	for _, t := range old {
		if _, flying := t.obs.InFlight(); !flying {
			continue
		}
		if _, found := findTarget(next, t.domain); !found {
			s.probes.orphans++
		}
	}
	s.probes.targets = next
	return s
}

// ProbeEpoch returns the current probe epoch of s. A new configuration
// and a resolver path that can differ each start a new epoch, and a
// probe pass of an older epoch is no proof for a lookup (see
// startWarmUps).
func ProbeEpoch(s State) uint64 { return s.probes.epoch }

// newProbeEpoch starts a new epoch: each target is due at once, and its
// retry wait starts again.
func (s State) newProbeEpoch() State {
	s.probes.epoch++
	next := slices.Clone(s.probes.targets)
	for i := range next {
		next[i].due, next[i].wait = s.now, 0
	}
	s.probes.targets = next
	return s
}

// probeConverged takes the resolver part of a convergence report. A
// failed resolver read tells nothing, and changes nothing.
func (s State) probeConverged(r reconcile.ResolverReport) State {
	if r.Digest == "" {
		return s
	}
	changed := r.Wrote || r.Digest != s.probes.digest && !s.probes.wrote
	s.probes.digest, s.probes.wrote, s.probes.shadowed = r.Digest, r.Wrote, slices.Clone(r.Shadowed)
	s = s.retarget()
	if changed {
		s = s.newProbeEpoch()
	}
	return s
}

// applyProbeDone takes the result of a probe. A result of an older epoch
// counts for the phase, and its target gets a new probe at once. A pass
// in the current epoch waits for the backstop. A failure in the current
// epoch waits for the retry wait, which doubles for each failure in a
// row.
func (s State) applyProbeDone(ev ProbeDone, out []Effect) (State, []Effect) {
	i, found := findTarget(s.probes.targets, ev.Domain)
	if found {
		f, flying := s.probes.targets[i].obs.InFlight()
		found = flying && f.ID == ev.ID
	}
	if !found {
		// The target left the set during the flight.
		s.probes.orphans = max(s.probes.orphans-1, 0)
		return s, out
	}
	next := slices.Clone(s.probes.targets)
	t := &next[i]
	t.obs, _ = t.obs.Finish(ev.ID, t.flightEpoch, ev.Err, s.now)
	if f, failing := t.obs.Failing(); failing && f.Count == 1 {
		out = append(out, ProbeFailing{Domain: t.domain, Err: ev.Err})
	}
	switch {
	case t.flightEpoch != s.probes.epoch:
		t.due, t.wait = s.now, 0
	case ev.Err == nil:
		t.due, t.wait = s.now.Add(ProbeBackstop), 0
	default:
		// The same shape as the accept backoff of ipc.Server.
		t.wait = min(max(t.wait*2, ProbeRetryMin), ProbeRetryMax)
		t.due = s.now.Add(t.wait)
	}
	s.probes.targets = next
	return s, out
}

// probesRun reports whether probes start: only after a convergence of
// the active configuration. Before it, the resolver entries of the
// configuration are possibly not written, and a probe would only use its
// budget.
func (s State) probesRun() bool {
	c, ok := s.Config().(Configured)
	return ok && s.enf.last != nil && s.enf.last.gen == c.Active.Gen
}

// startProbes starts each due probe while fewer than ProbeConcurrency
// probes are in flight. A due probe above the bound starts after a
// result comes.
func (s State) startProbes(out []Effect) (State, []Effect) {
	if !s.probesRun() {
		return s, out
	}
	flying := s.probesInFlight()
	var next []probeTarget
	for i, t := range s.probes.targets {
		if flying >= ProbeConcurrency {
			break
		}
		if _, busy := t.obs.InFlight(); busy || s.now.Before(t.due) {
			continue
		}
		if next == nil {
			next = slices.Clone(s.probes.targets)
		}
		s.nextID++
		next[i].obs, _ = t.obs.Start(s.nextID)
		next[i].flightEpoch = s.probes.epoch
		out = append(out, StartProbe{ID: s.nextID, Domain: t.domain})
		flying++
	}
	if next != nil {
		s.probes.targets = next
	}
	return s, out
}

func (s State) probesInFlight() int {
	n := s.probes.orphans
	for _, t := range s.probes.targets {
		if _, busy := t.obs.InFlight(); busy {
			n++
		}
	}
	return n
}

// probeWake returns the earliest time at which a probe can start. It
// reports false when no probe waits for a time: no probe starts before
// the convergence of the configuration, each target is in flight, or
// the probes in flight are at the bound, and a result starts the next
// one.
func (s State) probeWake() (time.Time, bool) {
	if !s.probesRun() || s.probesInFlight() >= ProbeConcurrency {
		return time.Time{}, false
	}
	var next time.Time
	for _, t := range s.probes.targets {
		if _, busy := t.obs.InFlight(); busy {
			continue
		}
		if next.IsZero() || t.due.Before(next) {
			next = t.due
		}
	}
	return next, !next.IsZero()
}

// probeProblems returns one Problem for each target whose last probe
// failed, and for each target that never had a result. A target whose
// last probe passed in an older epoch has no Problem: its new probe is
// due, and a failure then makes one. The Problems do not void
// enforcement: without ifbound-dns, a protected name does not resolve.
func probeProblems(s State) []reconcile.Problem {
	var out []reconcile.Problem
	for _, t := range s.probes.targets {
		_, failing := t.obs.Failing()
		_, passed := t.obs.Last()
		switch {
		case failing:
			out = append(out, reconcile.Problem{Text: "ifbound-dns not connected: no probe below " + t.domain.String() + " reached it; the probe tries again"})
		case !passed:
			out = append(out, reconcile.Problem{Text: "ifbound-dns not connected: no probe below " + t.domain.String() + " reached it yet"})
		}
	}
	return out
}

// Proven returns the current epoch when the last probe of the target
// that covers name passed in it. That target is name, or the nearest one
// above it. It reports false when name has no such target, when the last
// probe of the target failed, and when no probe of the target ended in
// the current epoch: a pass of an older epoch counts for the phase, but
// it is no proof for a lookup. The shell starts the lookup of a warm-up
// name once for each new epoch that Proven returns.
func Proven(s State, name policy.Domain) (uint64, bool) {
	best := -1
	for i, t := range s.probes.targets {
		if !covers(t.domain, name) {
			continue
		}
		if best < 0 || len(t.domain.String()) > len(s.probes.targets[best].domain.String()) {
			best = i
		}
	}
	if best < 0 {
		return 0, false
	}
	t := s.probes.targets[best]
	if _, failing := t.obs.Failing(); failing {
		return 0, false
	}
	last, ok := t.obs.Last()
	return last.Value, ok && last.Value == s.probes.epoch
}

// covers reports whether name is domain or a name below it.
func covers(domain, name policy.Domain) bool {
	return name == domain || strings.HasSuffix(name.String(), "."+domain.String())
}

func findTarget(targets []probeTarget, d policy.Domain) (int, bool) {
	return slices.BinarySearchFunc(targets, d, func(t probeTarget, d policy.Domain) int {
		return compareDomains(t.domain, d)
	})
}

func compareDomains(a, b policy.Domain) int { return strings.Compare(a.String(), b.String()) }
