package core

import (
	"errors"
	"time"
)

// ErrStopped rejects a report after the daemon stopped.
var ErrStopped = errors.New("daemon: stopped")

// Started is the first event of a daemon. Step then loads the stored
// configuration.
type Started struct{ At time.Time }

// Stopped is the last event of a daemon. Step closes the gate with
// ErrStopped, ends each Apply that waits, and closes the book. Each later event changes nothing and
// gives no effect. The phase stays: the enforcement stays in place while
// the daemon is down.
type Stopped struct{ At time.Time }

func (e Started) at() time.Time { return e.At }
func (e Stopped) at() time.Time { return e.At }

// LoadConfig loads the stored configuration. Its result is a ConfigRead.
type LoadConfig struct{}

// CloseBook closes the book that the shell holds, after each report that
// runs. Each acknowledged lease is already durable, so the close writes
// nothing, and it has no result. The shell holds no book after it.
type CloseBook struct{}

func (LoadConfig) isEffect() {}
func (LoadConfig) isSync()   {}
func (CloseBook) isEffect()  {}
func (CloseBook) isSync()    {}

// stop makes s the state of a stopped daemon.
func (s State) stop() (State, []Effect) {
	s.stopped = true
	s, out := s.stopApplies(nil)
	if c, ok := s.Config().(Configured); ok {
		switch c.Book.(type) {
		case BookAdopting, BookLoaded:
			out = append(out, CloseBook{})
		case BookLoading, BookUnloadable:
		}
	}
	return s, out
}
