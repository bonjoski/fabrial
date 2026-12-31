package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
)

// configureInteractiveTopCmd builds an interactive companion command that lets
// the child handle console interrupt signals and restore console modes without
// being hard-killed by WaitDelay.
func configureInteractiveTopCmd(ctx context.Context, binPath string, args []string) *exec.Cmd {
	//nolint:gosec // G204: binPath is resolved by resolveFabrialTopBinary.
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Cancel = func() error { return nil }
	cmd.WaitDelay = 0
	return cmd
}

// handleTopExit maps a child Run error and ProcessState to a CLI exit code and
// whether an unexpected launch/runtime error should be printed to stderr.
func handleTopExit(runErr error, state *os.ProcessState) (int, bool) {
	if runErr == nil {
		return 0, false
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return exitErr.ExitCode(), false
	}
	if errors.Is(runErr, context.Canceled) && state != nil && state.Exited() {
		return state.ExitCode(), false
	}
	return 1, true
}
