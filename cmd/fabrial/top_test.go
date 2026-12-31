package main

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// TestFabrialBinaryZeroTUIDependency enforces the RFC-2026-11-25-63 0.00ms Hop Tax invariant:
// cmd/fabrial MUST NEVER import pkg/topui, Bubble Tea, Lip Gloss, or modernc.org/sqlite.
func TestFabrialBinaryZeroTUIDependency(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{range .Deps}}{{println .}}{{end}}", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps failed: %v\n%s", err, string(out))
	}
	deps := string(out)
	forbidden := []string{
		"github.com/bonjoski/fabrial/pkg/topui",
		"github.com/charmbracelet/bubbletea",
		"github.com/charmbracelet/lipgloss",
		"modernc.org/sqlite",
	}
	for _, pkg := range forbidden {
		if strings.Contains(deps, pkg) {
			t.Fatalf("HOT-PATH REGRESSION: cmd/fabrial illegally imports decoupled TUI/DB dependency %q", pkg)
		}
	}
}

func TestTopWindows_InterruptPolicy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cmd := configureInteractiveTopCmd(ctx, "fabrial-top.exe", []string{"--help"})
	if cmd.Cancel == nil {
		t.Fatal("expected non-nil Cancel callback")
	}
	if err := cmd.Cancel(); err != nil {
		t.Fatalf("expected Cancel to return nil so child handles CTRL_C, got %v", err)
	}
	if cmd.WaitDelay != 0 {
		t.Fatalf("expected WaitDelay == 0 for interactive Ctrl-C handling, got %v", cmd.WaitDelay)
	}
	cancel()

	// Verify handleTopExit preserves child exit code on context.Canceled when exited.
	if runtime.GOOS != "windows" {
		exitedCmd := exec.Command("/bin/sh", "-c", "exit 7")
		_ = exitedCmd.Run()
		code, printErr := handleTopExit(context.Canceled, exitedCmd.ProcessState)
		if code != 7 || printErr {
			t.Fatalf("expected (7, false) for exited process on context.Canceled, got (%d, %v)", code, printErr)
		}
	}

	// Non-exited context cancellation or generic error should return (1, true).
	if code, printErr := handleTopExit(errors.New("exec failed"), nil); code != 1 || !printErr {
		t.Fatalf("expected (1, true) for generic error, got (%d, %v)", code, printErr)
	}
	if code, printErr := handleTopExit(nil, nil); code != 0 || printErr {
		t.Fatalf("expected (0, false) for nil error, got (%d, %v)", code, printErr)
	}
}
