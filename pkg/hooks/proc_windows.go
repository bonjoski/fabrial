//go:build windows

package hooks

import (
	"os/exec"
	"time"
)

func configureIsolatedSubprocess(cmd *exec.Cmd) {
	cmd.WaitDelay = 1 * time.Second
}
