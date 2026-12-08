package pf

import (
	"errors"
	"io/fs"
	"syscall"
	"testing"
)

// TestRulesetKindAction checks that each kind selects its own ruleset.
// The kernel selects the ruleset from the action, so two kinds with the
// same action read the same rules.
func TestRulesetKindAction(t *testing.T) {
	kinds := []RulesetKind{RulesetFilter, RulesetScrub, RulesetNAT, RulesetBINAT, RulesetRDR, RulesetDummynet}
	seen := map[uint8]RulesetKind{}
	for _, k := range kinds {
		act, err := k.action()
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if other, ok := seen[act]; ok {
			t.Errorf("kinds %s and %s map to the same action %d", k, other, act)
		}
		seen[act] = k
	}
	if _, err := RulesetKind(len(kinds)).action(); !errors.Is(err, errKind) {
		t.Errorf("an unknown kind: got %v, want errKind", err)
	}
}

// TestReadAgain checks the reads of Rules for a ruleset that changes
// during the read. The e2e tests cannot cause the change at the moment
// of a read.
func TestReadAgain(t *testing.T) {
	other := errors.New("other")
	for _, tc := range []struct {
		name      string
		errs      []error // the error of each read, in order; the last one repeats
		wantCalls int
		wantErr   error
	}{
		{"no change", []error{nil}, 1, nil},
		{"one change", []error{ErrChanged, nil}, 2, nil},
		{"a change during each read", []error{ErrChanged}, readTries, ErrChanged},
		{"another error", []error{other}, 1, other},
		{"another error after a change", []error{ErrChanged, other}, 2, other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := readAgain(func() (int, error) {
				e := tc.errs[min(calls, len(tc.errs)-1)]
				calls++
				if e != nil {
					return 0, e
				}
				return calls, nil
			})
			if calls != tc.wantCalls || !errors.Is(err, tc.wantErr) {
				t.Errorf("%d reads, err %v; want %d reads, err %v", calls, err, tc.wantCalls, tc.wantErr)
			}
			if err == nil && got != calls {
				t.Errorf("result = %d, want the result %d of the last read", got, calls)
			}
		})
	}
}

// TestChangeErr checks the errors of a DIOCCHANGERULE change. A stale
// ticket gives EINVAL, which the e2e tests cannot cause on demand.
func TestChangeErr(t *testing.T) {
	if got := changeErr(syscall.EINVAL); !errors.Is(got, ErrChanged) {
		t.Errorf("changeErr(EINVAL) = %v, want ErrChanged", got)
	}
	if got := changeErr(syscall.EBUSY); !errors.Is(got, ErrChanged) {
		t.Errorf("changeErr(EBUSY) = %v, want ErrChanged", got)
	}
	if got := changeErr(syscall.EPERM); !errors.Is(got, fs.ErrPermission) {
		t.Errorf("changeErr(EPERM) = %v, want fs.ErrPermission", got)
	}
}
