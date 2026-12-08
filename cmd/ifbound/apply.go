package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/Nagato-Yuzuru/ifbound/internal/configstore"
	"github.com/Nagato-Yuzuru/ifbound/internal/ipc"
	"github.com/Nagato-Yuzuru/ifbound/internal/policy"
)

func newApplyCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use:   "apply [file]",
		Short: "Send a configuration file to ifboundd and print the new status",
		Long: "Apply checks the file and prints its errors. A valid file goes to ifboundd, " +
			"which stores it and reconfigures. The default file is " + d.inputConfig + ". " +
			"Apply needs root.\n\n" +
			"Exit codes: 0 ready, 1 error, 2 usage, 3 degraded, 4 unenforced, 5 starting, " +
			"6 result unknown (no reply came, and the status does not show the file).\n\n" +
			"When no reply comes, apply reads the status. A status with the digest of the file " +
			"shows that ifboundd applied the file: apply then prints the status and exits with " +
			"the code of the state.",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completeToml,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := d.inputConfig
			if len(args) == 1 {
				path = args[0]
			}
			data, err := readInput(cmd.Context(), path)
			if err != nil {
				return err
			}
			// The server checks again, because only its result counts. This
			// check spares a round trip when the file is bad.
			cfg, err := policy.ParseBytes(data)
			if err == nil {
				err = cfg.CheckUpstreams()
			}
			if err != nil {
				return configError(path, data, err)
			}
			rep, err := d.admin.Apply(cmd.Context(), data)
			if errors.Is(err, ipc.ErrNoReply) {
				rep, err = unknownResult(cmd.Context(), d, data, err)
			}
			if err != nil {
				return applyError(err)
			}
			if err := printStatus(d.stdout, rep); err != nil {
				// The state code is the result of the verb: keep it.
				_, _ = fmt.Fprintln(d.stderr, "ifbound:", err) //nolint:errcheck // nothing to do when stderr fails
			}
			return stateExit(rep.State)
		},
	}
}

// configError prefixes a configuration error with the file and, when the
// error has it, the line and column: "<file>:<line>:<column>: <error>".
// Without a place it prints "<file>: <error>".
func configError(path string, data []byte, err error) error {
	var fe *policy.FieldError
	if errors.As(err, &fe) {
		fe.Locate(data) // an error from the upstream check has no place yet
		if fe.Line > 0 {
			return fmt.Errorf("%s:%d:%d: %w", path, fe.Line, fe.Column, err)
		}
	}
	return fmt.Errorf("%s: %w", path, err)
}

// completeToml completes the one file argument with .toml files. It never
// calls the daemon.
func completeToml(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return []string{"toml"}, cobra.ShellCompDirectiveFilterFileExt
}

// statusWait bounds the status read after an Apply without a reply.
// ifboundd answers a status request from data at hand, so a longer wait
// means that it does not answer at all.
const statusWait = 2 * time.Second

// unknownResult finds the result of an Apply that got no reply: lost is
// its error. ifboundd finishes each Apply that it started, also when the
// client no longer waits, and its status shows the digest of the applied
// file from the moment that the stored file changes. So a status with
// the digest of data proves that ifboundd applied data: unknownResult
// then tells this on stderr and returns the status. Else it returns an
// error with the code exitLost: ifboundd refused the file, did not get
// the request, or still stores the file. A second apply of the same
// file is safe in each case.
//
// The status read does not end with ctx: an interrupt or a deadline can
// be the cause of the lost reply.
func unknownResult(ctx context.Context, d deps, data []byte, lost error) (ipc.StatusReport, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusWait)
	defer cancel()
	want := configstore.Digest(sha256.Sum256(data)).String()
	rep, err := d.admin.Status(ctx)
	switch {
	case err != nil:
		return ipc.StatusReport{}, &codeError{code: exitLost, err: fmt.Errorf(
			"apply: result unknown: %w; the status read failed: %w; run \"ifbound apply\" again", lost, err)}
	case rep.Config != want:
		return ipc.StatusReport{}, &codeError{code: exitLost, err: fmt.Errorf(
			"apply: result unknown: %w; the status does not show this file (digest %s); run \"ifbound apply\" again", lost, want)}
	}
	//nolint:errcheck // nothing to do when stderr fails
	_, _ = fmt.Fprintf(d.stderr, "ifbound: apply: result unknown: %v; the status shows this file (digest %s): ifboundd applied it\n", lost, want)
	return rep, nil
}

// applyError adds the next step for the errors that the operator can fix.
// An error with an exit code keeps it.
func applyError(err error) error {
	if _, ok := errors.AsType[*codeError](err); ok {
		return err
	}
	err = fmt.Errorf("apply: %w", err)
	switch {
	case errors.Is(err, ipc.ErrDenied):
		return fmt.Errorf("%w (run as root)", err)
	case errors.Is(err, ipc.ErrUnavailable):
		return fmt.Errorf("%w (is ifboundd running as root?)", err)
	case errors.Is(err, ipc.ErrProtocol):
		return fmt.Errorf("%w (ifbound and ifboundd can be of different versions: run \"ifbound version\")", err)
	default:
		return err
	}
}
