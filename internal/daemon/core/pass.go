package core

import (
	"errors"
	"slices"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
)

// Converge asks for one convergence pass with a trigger, a value of
// logattr.ConvergeTrigger. It is the last effect of its Step. The shell
// starts the pass after the current drain: it gives PassStarted to Step,
// converges with the state after that drain, and gives the result as
// Converged. Step asks again only after that Converged: the pass covers
// each trigger that comes before the shell reads its inputs.
type Converge struct{ Trigger string }

func (Converge) isEffect() {}
func (Converge) isSync()   {}

// PassStarted tells that the shell starts the pass of a Converge. Step
// reads the host file first: adoption and the tables must know the host
// addresses. While the book is not loaded, it then loads the book: it
// opens the book when the shell does not hold it, and adopts again when
// an adoption is still owed. The pass ends with Converged.
type PassStarted struct{ At time.Time }

func (e PassStarted) at() time.Time { return e.At }

// PhaseChanged tells that the phase is now Phase, and that it differs
// from the phase of the last PhaseChanged, or from the phase at start.
// No Step of a pass gives it but the Converged one, so the phases
// inside a pass are not told.
type PhaseChanged struct{ Phase Phase }

// StatesEnded tells that a convergence ended the pf connection states
// of Policies for Cause, a value of logattr.StatesCause. Policies is not
// empty.
type StatesEnded struct {
	Cause    string
	Policies []policy.Name
}

// PassEnded tells the end of one pass. Took is the time from PassStarted
// to Converged, and Writes the number of writes to the platform. Err is
// the error of the pass, or nil: the error of a book that did not load
// comes first in it. ErrType is the error.type of a non-nil Err.
// Repeated is true when the pass before failed with the same ErrType
// and the same text.
type PassEnded struct {
	Trigger  string
	Took     time.Duration
	Writes   int
	ErrType  string
	Err      error
	Repeated bool
}

func (PhaseChanged) isEffect() {}
func (PhaseChanged) isOut()    {}
func (StatesEnded) isEffect()  {}
func (StatesEnded) isOut()     {}
func (PassEnded) isEffect()    {}
func (PassEnded) isOut()       {}

// pass is what Step knows of the convergence passes.
type pass struct {
	// want is the trigger of the Converge whose pass did not start yet,
	// or "".
	want string
	// running is true from PassStarted to Converged. trigger and began
	// are those of the pass that runs.
	running bool
	trigger string
	began   time.Time
	// failed is the error.type and the error text of the last pass, or ""
	// when it succeeded. err is the error of that pass.
	failed string
	err    error
}

// PassErr returns the error of the last pass that ended, as PassEnded
// has it. It is nil before the first pass.
func PassErr(s State) error { return s.pass.err }

// wantPass asks for a pass with the trigger, unless a pass covers it: a
// Converge whose pass did not start yet, or a pass that runs and did not
// read its inputs yet.
func (s State) wantPass(trigger string, out []Effect) (State, []Effect) {
	if trigger == "" || s.pass.want != "" || s.pass.running {
		return s, out
	}
	s.pass.want = trigger
	return s, append(out, Converge{Trigger: trigger})
}

// startPass starts the pass of the Converge that waits. A state without
// a configuration has no pass.
func (s State) startPass() State {
	if _, ok := s.Config().(Configured); !ok {
		return s
	}
	s.pass.running, s.pass.trigger, s.pass.began = true, s.pass.want, s.now
	s.pass.want = ""
	return s
}

// endPass ends the pass that runs, with the book state that it ran
// under. It adds the StatesEnded of the pass to out, and returns the
// PassEnded apart: it comes after the PhaseChanged of the Step.
func (s State) endPass(ev Converged, book Book, out []Effect) (State, []Effect, []Effect) {
	if len(ev.Report.Narrowed) > 0 {
		out = append(out, StatesEnded{Cause: logattr.StatesCauseNarrowed, Policies: slices.Clone(ev.Report.Narrowed)})
	}
	end := PassEnded{Trigger: s.pass.trigger, Took: s.now.Sub(s.pass.began), Writes: ev.Report.Writes, Err: ev.Err}
	if end.Err != nil {
		end.ErrType = logattr.ErrorTypePlatform
	}
	if bookErr := bookError(book); bookErr != nil {
		if ev.Err == nil {
			end.ErrType = logattr.ErrorTypeSnapshot
		}
		end.Err = errors.Join(bookErr, ev.Err)
	}
	failed := ""
	if end.Err != nil {
		failed = end.ErrType + ": " + end.Err.Error()
		end.Repeated = failed == s.pass.failed
	}
	s.pass.failed, s.pass.err = failed, end.Err
	s.pass.running = false
	return s, out, []Effect{end}
}

// notePhase gives a PhaseChanged when the phase differs from the one
// that Step told last. It gives none while a pass runs.
func (s State) notePhase(out []Effect) (State, []Effect) {
	if s.pass.running {
		return s, out
	}
	p := PhaseOf(s)
	old := s.told()
	if p.Lifecycle == old.Lifecycle && p.Installed == old.Installed && slices.Equal(p.Reasons, old.Reasons) {
		return s, out
	}
	s.phase = &p
	return s, append(out, PhaseChanged{Phase: p})
}

// told returns the phase that Step told last: the phase at start before
// the first PhaseChanged.
func (s State) told() Phase {
	if s.phase == nil {
		return PhaseOf(State{})
	}
	return *s.phase
}
