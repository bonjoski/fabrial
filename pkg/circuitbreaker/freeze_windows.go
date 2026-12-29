//go:build windows

package circuitbreaker

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

func verifyProcessTarget(pid int) error {
	return nil
}

func freezeProcessTree(pid int, _ int64) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Fallback to PowerShell process suspend on Windows
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", fmt.Sprintf("Get-Process -Id %d | ForEach-Object { $_.Suspend() }", pid))
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("windows process suspend failed: %w", err)
	}
	return "suspended", nil
}

func unfreezeProcessTree(pid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", fmt.Sprintf("Get-Process -Id %d | ForEach-Object { $_.Resume() }", pid))
	cmd.WaitDelay = 3 * time.Second
	return cmd.Run()
}
