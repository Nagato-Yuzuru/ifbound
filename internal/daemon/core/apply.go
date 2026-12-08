package core

import (
	"errors"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/configstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/logattr"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
)

// ApplyID identifies one Apply. The shell gives each Apply a new ID.
type ApplyID uint64

// ApplyAsked tells that a client asks for the Apply ID. Step then stores
// its configuration. Step does not see the client: after ApplyAsked, the
// Apply runs to its ApplyDone also when the client no longer waits.
type ApplyAsked struct {
	At time.Time
	ID ApplyID
}

// ConfigStored is the result of StoreConfig. A nil Err, and an Err that
// wraps configstore.ErrNotDurable, mean that the stored file now holds
// Config with Digest. Each other Err means that the store changed
// nothing.
type ConfigStored struct {
	At     time.Time
	ID     ApplyID
	Config policy.Config
	Digest configstore.Digest
	Err    error
}

func (e ApplyAsked) at() time.Time   { return e.At }
func (e ConfigStored) at() time.Time { return e.At }

// StoreConfig checks and stores the configuration of the Apply ID, as
// configstore.Store does. Its result is a ConfigStored.
type StoreConfig struct{ ID ApplyID }

// ApplyDone ends the Apply ID: the shell replies to its client. Applied
// is true when the configuration of the Apply became the active one;
// the convergence that follows it has then ended, and its outcome is in
// the phase. Err is the error of the store, or ErrStopped when the
// daemon stopped before that convergence. With Applied, a non-nil Err
// wraps configstore.ErrNotDurable. ErrType is the error.type of a
// non-nil Err. Previous is the digest of the configuration that was
// active before the Apply, when HadConfig.
type ApplyDone struct {
	ID        ApplyID
	Applied   bool
	Err       error
	ErrType   string
	Previous  configstore.Digest
	HadConfig bool
}

func (StoreConfig) isEffect() {}
func (StoreConfig) isSync()   {}
func (ApplyDone) isEffect()   {}
func (ApplyDone) isOut()      {}

// applyStored takes the result of the store of an Apply. A store that
// changed nothing ends the Apply at once, and changes nothing in the
// state. Else the configuration becomes the active one as for a
// ConfigRead, and the Apply ends with the next Converged: a new
// configuration always asks for a pass, or a pass that did not read its
// inputs yet covers it. It returns the trigger of the convergence, or
// "", and apart the ApplyDone of an Apply that ends at once.
func (s State) applyStored(ev ConfigStored, out []Effect) (State, []Effect, string, []Effect) {
	done := ApplyDone{ID: ev.ID, Err: ev.Err}
	if c, ok := s.Config().(Configured); ok {
		done.Previous, done.HadConfig = c.Active.Digest, true
	}
	switch {
	case ev.Err == nil:
	case errors.Is(ev.Err, configstore.ErrNotDurable):
		done.ErrType = logattr.ErrorTypeConfigNotDurable
	default:
		done.ErrType = logattr.ErrorTypeConfigFile
		if _, ok := errors.AsType[*policy.FieldError](ev.Err); ok {
			done.ErrType = logattr.ErrorTypeConfigInvalid
		}
		return s, out, "", []Effect{done}
	}
	done.Applied = true
	s, out, trigger := s.applyConfig(ConfigRead{At: ev.At, Config: ev.Config, Digest: ev.Digest}, out)
	// A new slice: an older State keeps its own list.
	s.applies = append(s.applies[:len(s.applies):len(s.applies)], done)
	return s, out, trigger, nil
}

// endApplies ends each Apply that waits for a convergence.
func (s State) endApplies(tail []Effect) (State, []Effect) {
	for _, done := range s.applies {
		tail = append(tail, done)
	}
	s.applies = nil
	return s, tail
}

// stopApplies ends each Apply that waits for a convergence, with
// ErrStopped: the stored file holds its configuration, and the next
// start loads it.
func (s State) stopApplies(out []Effect) (State, []Effect) {
	for _, done := range s.applies {
		done.Applied, done.Err, done.ErrType = false, ErrStopped, logattr.ErrorTypeStopped
		out = append(out, done)
	}
	s.applies = nil
	return s, out
}
