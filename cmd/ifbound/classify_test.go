package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Nagato-Yuzuru/ifbound/internal/ipc"
)

// TestApplyErrorClassification checks the exit code of each error of
// ControlClient.Apply that is not a lost reply. The CLI matches the error
// types only. A lost reply (ipc.ErrNoReply) goes to unknownResult first:
// see TestApplyLostReplyWithTheFileInTheStatus.
func TestApplyErrorClassification(t *testing.T) {
	// The peer-credential failures happen before the send. The kernel
	// gives them only in a race, so the test builds the errors in the
	// format of internal/ipc.
	peerCred := fmt.Errorf("%w: %v", ipc.ErrUnavailable, fmt.Errorf("LOCAL_PEERCRED: %w", syscall.ENOTCONN))
	peerConn := fmt.Errorf("%w: %v", ipc.ErrUnavailable, fmt.Errorf("reading peer credentials: %w", syscall.EBADF))
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"peer credentials fail", peerCred, 1},
		{"peer connection fails", peerConn, 1},
		{"context ended before the send", context.Canceled, 1},
		{"refused", fmt.Errorf("%w: bad policy", ipc.ErrRejected), 1},
		{"unknown result", &codeError{code: exitLost, err: ipc.ErrNoReply}, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := exitCode(applyError(tt.err)); got != tt.want {
				t.Errorf("exit = %d, want %d: %v", got, tt.want, applyError(tt.err))
			}
		})
	}
}

// The deadline of the client ends while the daemon works, and the status
// does not show the file: the result is unknown.
func TestApplyTimeoutWhileTheDaemonWorksExits6(t *testing.T) {
	f := &fakeDaemon{block: true, reached: make(chan struct{}, 1), release: make(chan struct{})}
	c := serveAdmin(t, f)
	t.Cleanup(func() { close(f.release) })
	// A real-time wait: the test checks the deadline path of the client,
	// and no event of the client or the server marks that deadline.
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()

	got := executeCtx(ctx, t, deps{admin: c}, "apply", writeFile(t, validConfig))

	if got.code != 6 || !strings.Contains(got.stderr, "result unknown") || !strings.Contains(got.stderr, "ifbound apply") {
		t.Errorf("exit = %d, stderr %q, want 6, \"result unknown\", and the hint to apply again", got.code, got.stderr)
	}
}

func TestApplyStaleSocketExits1(t *testing.T) {
	path := socketPath(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the socket file after the close: a crashed daemon leaves it.
	ln.(*net.UnixListener).SetUnlinkOnClose(false) //nolint:forcetypeassert // a unix listener
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	got := execute(t, deps{admin: ipc.NewControlClient(path, uid())}, "apply", writeFile(t, validConfig))

	if got.code != 1 || strings.Contains(got.stderr, "result unknown") {
		t.Errorf("exit = %d, stderr %q, want 1 and no lost-reply text", got.code, got.stderr)
	}
}

func TestApplyEmptyFileDoesNotCallTheServer(t *testing.T) {
	f := ready()

	got := execute(t, deps{admin: serveAdmin(t, f)}, "apply", writeFile(t, ""))

	if got.code != 1 || len(f.appliedFiles()) != 0 {
		t.Errorf("exit = %d, calls = %d, want 1 and 0 (stderr %q)", got.code, len(f.appliedFiles()), got.stderr)
	}
}
