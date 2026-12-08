package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/addrstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/configstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/daemon/core"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
)

// Reconfigure runs an Apply without the store, for the tests that
// inject faults into a configuration change. Its error is that of the
// convergence. Status.Config becomes zero, because no stored file holds
// cfg. See Apply for ctx.Err() and ErrStopped.
func (d *Daemon) Reconfigure(ctx context.Context, cfg policy.Config) error {
	r, err := d.apply(ctx, func() (policy.Config, configstore.Digest, error) {
		return cfg, configstore.Digest{}, nil
	})
	if err != nil {
		return err
	}
	return r.pass
}

// SetStore replaces configstore.Store for Apply. Call it before Run.
func (d *Daemon) SetStore(f func(path string, data []byte, gid int) (policy.Config, configstore.Digest, error)) {
	d.store = f
}

// ErrInjectedBook is the error of a book write that SetBookFault fails.
var ErrInjectedBook = errors.New("daemon test: injected book write fault")

// SetBookFault makes the writes of the address book fail while fail is
// set: Commit of a Pending that is not empty, and Adopt with an address.
// A failed write changes nothing, as a failed commit of the store
// does. Expire and Prune still run. Call it before Run.
func (d *Daemon) SetBookFault(fail *atomic.Bool) {
	open := d.openBook
	d.openBook = func(path, legacy string, retain time.Duration) (addrBook, error) {
		b, err := open(path, legacy, retain)
		if err != nil {
			return nil, err
		}
		return faultyBook{addrBook: b, fail: fail}, nil
	}
}

type faultyBook struct {
	addrBook
	fail *atomic.Bool
}

func (b faultyBook) Commit(ctx context.Context, p addrstore.Pending) error {
	if b.fail.Load() && !p.Empty() {
		return ErrInjectedBook
	}
	return b.addrBook.Commit(ctx, p)
}

func (b faultyBook) Apply(ctx context.Context, op addrstore.Op) (int, error) {
	if !b.fail.Load() {
		return b.addrBook.Apply(ctx, op)
	}
	switch op := op.(type) {
	case addrstore.Adopt:
		for _, addrs := range op.Found {
			if len(addrs) > 0 {
				return 0, ErrInjectedBook
			}
		}
	case addrstore.Expire, addrstore.Prune:
	}
	return b.addrBook.Apply(ctx, op)
}

// Cut ends the loop of a daemon right after one effect, as a crash of
// the process does at that point: the loop runs no later effect, takes
// no event, and does not close the address book. See CutAfterEffect.
type Cut struct {
	at    int
	count atomic.Int64
	fired atomic.Bool
	// last is the effect that the cut came after. The loop writes it
	// before fired.
	last core.Effect
	// book is the open address book. Only the loop writes it.
	book addrBook
}

// cutSignal is the panic value that ends the loop at the cut.
type cutSignal struct{}

// CutAfterEffect makes the loop end right after its effect number n,
// counted from 1. With n = 0 it only counts the effects. Call it before
// Run, and run the daemon with RunToCut.
func (d *Daemon) CutAfterEffect(n int) *Cut {
	c := &Cut{at: n}
	open := d.openBook
	d.openBook = func(path, legacy string, retain time.Duration) (addrBook, error) {
		b, err := open(path, legacy, retain)
		if err == nil {
			c.book = b
		}
		return b, err
	}
	d.afterEffect = func(e core.Effect) {
		if c.count.Add(1) == int64(c.at) {
			c.last = e
			c.fired.Store(true)
			panic(cutSignal{})
		}
	}
	return c
}

// RunToCut is Run for a daemon with CutAfterEffect. At the cut it
// returns nil, after the deferred calls of Run: Run then no longer
// answers, and the address book is still open.
func (d *Daemon) RunToCut(ctx context.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(cutSignal); !ok {
				panic(r)
			}
		}
	}()
	return d.Run(ctx)
}

// Fired reports whether the cut came.
func (c *Cut) Fired() bool { return c.fired.Load() }

// Effects returns the number of effects that the loop ran.
func (c *Cut) Effects() int { return int(c.count.Load()) }

// After returns the name of the type of the effect that the cut came
// after. Call it only after Fired reported true.
func (c *Cut) After() string { return fmt.Sprintf("%T", c.last) }

// Release closes the address book that the cut left open, as the end of
// the process does: the close writes nothing. Call it after RunToCut
// returned.
func (c *Cut) Release() {
	if c.book != nil {
		_ = c.book.Close() //nolint:errcheck // the close writes nothing
	}
}
