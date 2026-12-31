//go:build windows

package topui

import (
	"fmt"
	"os"
	"os/exec"
)

// killVerifiedProcessGroup terminates the verified process on Windows.
func killVerifiedProcessGroup(pid int) error {
	if pid <= 1 || pid == os.Getpid() {
		return fmt.Errorf("refusing to signal protected pid %d", pid)
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

func cancelActionCmd(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
