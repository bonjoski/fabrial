//go:build windows

package queue

import (
	"os"
)

type slotLock struct {
	file *os.File
}

func tryLockSlotFile(path string) (*slotLock, bool, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, false, err
	}
	return &slotLock{file: f}, true, nil
}

func unlockSlotFile(l *slotLock) {
	if l != nil && l.file != nil {
		_ = l.file.Close()
	}
}
