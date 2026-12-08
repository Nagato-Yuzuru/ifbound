package daemon

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/addrstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/blockable"
	"github.com/Nagato-Yuzuru/ifbound/internal/daemon/core"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
	"github.com/Nagato-Yuzuru/ifbound/internal/reconcile"
)

// addrBook is the address book as the loop uses it. *addrstore.Store
// implements it; a test wraps it to fail its writes.
type addrBook interface {
	Addrs(name policy.Name) []blockable.Addr
	Touch(names []policy.Name, addrs []blockable.Addr, ttl time.Duration, at time.Time) (addrstore.Pending, error)
	Commit(ctx context.Context, p addrstore.Pending) error
	Apply(ctx context.Context, op addrstore.Op) (int, error)
	Facts() <-chan addrstore.BookFacts
	Damage() error
	Fresh() bool
	Torn() bool
	Close() error
}

// emptyBook is the address source of an add-only convergence, while the
// address book does not open. It has no address.
type emptyBook struct{}

func (emptyBook) Addrs(policy.Name) []blockable.Addr { return nil }

// openBookFunc opens the address book at path, as addrstore.Open does.
type openBookFunc func(path, legacy string, retain time.Duration) (addrBook, error)

func openStore(path, legacy string, retain time.Duration) (addrBook, error) {
	s, err := addrstore.Open(path, legacy, retain)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// latestFacts returns the latest facts of the open book. The loop calls
// the book synchronously, and the book sends its facts before a call
// returns, so the value is never older than the last call.
func (sh *shell) latestFacts() addrstore.BookFacts {
	select {
	case f := <-sh.book.Facts():
		sh.facts = f
	default:
	}
	return sh.facts
}

// factsChan returns the channel of the facts of the open book, or nil when
// the loop holds no book: a receive from nil blocks forever.
func (sh *shell) factsChan() <-chan addrstore.BookFacts {
	if sh.book == nil {
		return nil
	}
	return sh.book.Facts()
}

// publishView publishes the gate and the book for the reports. The
// ledger is the book only while the gate is open: a closed gate needs
// none.
func (sh *shell) publishView() {
	var ledger reconcile.Ledger
	if _, open := sh.gate.State.(core.Open); open {
		ledger = sh.book
	}
	publishView(sh.view, sh.gate, ledger)
}

// openBookNow runs e. After a good open, the shell holds the book.
func (sh *shell) openBookNow(e core.OpenBook) core.BookOpened {
	b, err := sh.openBook(sh.addrStore, sh.snapshot, e.Retain)
	if err != nil {
		return core.BookOpened{At: time.Now(), Err: err}
	}
	sh.book = b
	return core.BookOpened{At: time.Now(), Facts: sh.latestFacts(), Damage: b.Damage(), Torn: b.Torn(), Fresh: b.Fresh()}
}

// adoptBook runs e. After a good read of the host file, the host
// addresses are not adopted: the file is their source of truth, not the
// book. Before a good read, they are adopted. TTL 0: each entry gets a
// fresh retain period. After a failure, the book stays open: core owns
// its state, and the next pass adopts again.
func (sh *shell) adoptBook(ctx context.Context, e core.AdoptBook) core.BookAdopted {
	found, err := sh.rec.Adoptable(ctx, e.Policies)
	if err != nil {
		return core.BookAdopted{At: time.Now(), Err: fmt.Errorf("adopting kernel entries: %w", err)}
	}
	if a, ok := sh.active(); ok {
		if _, read := sh.core.HostFile(); read {
			hosts := sh.hostAddrs(ctx, a)
			for name, addrs := range found {
				sorted := hosts[name]
				found[name] = slices.DeleteFunc(addrs, func(a blockable.Addr) bool {
					_, found := slices.BinarySearchFunc(sorted, a, blockable.Addr.Compare)
					return found
				})
			}
		}
	}
	if _, err := sh.book.Apply(ctx, addrstore.Adopt{Found: found, At: time.Now()}); err != nil {
		return core.BookAdopted{At: time.Now(), Err: fmt.Errorf("saving adopted entries: %w", err)}
	}
	return core.BookAdopted{At: time.Now(), Facts: sh.latestFacts()}
}

// expireBook runs e. A removal is final also when its delete fails, so a
// failed delete does not make the expiry come again at once; the next
// start removes the entries from disk.
func (sh *shell) expireBook(ctx context.Context, e core.ExpireBook) core.BookExpired {
	n, _ := sh.book.Apply(ctx, addrstore.Expire{At: e.At}) //nolint:errcheck // see above
	return core.BookExpired{At: time.Now(), Removed: n, Facts: sh.latestFacts()}
}

// pruneBook runs e. A failed delete keeps the entries on disk only; the
// next Prune after a start removes them again.
func (sh *shell) pruneBook(ctx context.Context, e core.PruneBook) core.BookChanged {
	_, _ = sh.book.Apply(ctx, addrstore.Prune{Keep: e.Keep}) //nolint:errcheck // see above
	return core.BookChanged{At: time.Now(), Facts: sh.latestFacts()}
}

// closeBook runs core.CloseBook. The reports stop first: the closed gate
// of the Stopped step turns away each new report, and the exclusive
// section waits for each report that runs.
func (sh *shell) closeBook() {
	sh.rec.Guard.Exclusive(func(reconcile.Backend) {
		if sh.book == nil {
			return
		}
		_ = sh.book.Close() //nolint:errcheck // nothing is left to write, so a close error loses nothing
		sh.book = nil
	})
}
