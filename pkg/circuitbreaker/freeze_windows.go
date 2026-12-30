//go:build windows

package circuitbreaker

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"time"
)

func verifyProcessTarget(pid int) error {
	return nil
}

func freezeProcessTree(pid int, _ int64) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("refusing to suspend non-positive PID %d", pid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Fallback to PowerShell process suspend on Windows
	//nolint:gosec // G204: pid is validated > 0 and formatted via strconv.Itoa; fixed PowerShell command
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "Get-Process -Id "+strconv.Itoa(pid)+" | ForEach-Object { $_.Suspend() }")
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("windows process suspend failed: %w", err)
	}
	return "suspended", nil
}

func unfreezeProcessTree(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("refusing to resume non-positive PID %d", pid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	//nolint:gosec // G204: pid is validated > 0 and formatted via strconv.Itoa; fixed PowerShell command
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "Get-Process -Id "+strconv.Itoa(pid)+" | ForEach-Object { $_.Resume() }")
	cmd.WaitDelay = 3 * time.Second
	return cmd.Run()
}
