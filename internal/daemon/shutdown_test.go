package daemon_test

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/daemon"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile/reconciletest"
)

// A refresh that the record of an earlier answer covers is not written.
// A stop then writes nothing, and a restart still keeps the address for
// the full retain period after its last answer.
func TestRecordCoversTheRefreshesAfterIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, configV1)
		h.wantState(daemon.StateReady)
		a := netip.MustParseAddr("203.0.113.1")
		if err := h.observe(obs("www.example.net", a.String())); err != nil {
			t.Fatalf("Observe: %v", err)
		}
		time.Sleep(20 * time.Minute) // the record of the first answer covers this one
		last := time.Now()
		if err := h.observe(obs("www.example.net", a.String())); err != nil {
			t.Fatalf("Observe: %v", err)
		}

		h.stop()

		want := last.Add(time.Hour)
		if got, ok := h.savedExpiry("web", a); !ok || got.Before(want) {
			t.Errorf("saved expiry after stop = %v (present %v), want at least %v", got, ok, want)
		}
	})
}

// slowRead is a Backend whose Read takes d until off is set, as a slow
// pfctl does. Each convergence reads the Backend, after the loop gave
// the inputs of the pass to core.
type slowRead struct {
	*reconciletest.Backend
	d   time.Duration
	off *atomic.Bool
}

func (b slowRead) Read(ctx context.Context) (reconcile.BackendState, error) {
	if !b.off.Load() {
		time.Sleep(b.d)
	}
	return b.Backend.Read(ctx)
}

// When each convergence takes longer than SelfHealInterval, the
// self-heal timer is due at the end of each pass, so each pass asks for
// the next one. The loop still takes an event between two passes: a stop
// ends Run.
func TestStopEndsRunWhileEachPassAsksForTheNext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSpec(t, configV1)
		var off atomic.Bool
		s.be = slowRead{Backend: s.world.Backend(), d: daemon.SelfHealInterval + time.Second, off: &off}
		h := launch(t, s)
		time.Sleep(10 * daemon.SelfHealInterval)
		if n := len(h.logs.events("convergence")); n < 3 {
			t.Fatalf("%d passes in 10 self-heal intervals, want passes that follow each other", n)
		}

		stopped := make(chan struct{})
		go func() {
			h.stop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(10 * daemon.SelfHealInterval):
			// A fast pass asks for no next pass, so Run can end and the
			// bubble can close.
			off.Store(true)
			<-stopped
			t.Fatal("Run did not return while the passes followed each other: the loop took no event between them")
		}
	})
}
