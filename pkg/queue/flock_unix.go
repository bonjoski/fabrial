//go:build unix

package queue

import (
	"context"
	"errors"
	"os"
	"runtime"

	"github.com/bonjoski/kit/uds"
)

type slotLock struct {
	lock *uds.FileLock
}

func tryLockSlotFile(path string) (*slotLock, bool, error) {
	var (
		lock *uds.FileLock
		err  error
	)
	// Retry transient ENOENT from concurrent Darwin APFS openat(O_CREAT|O_NOFOLLOW) races.
	for attempt := 0; attempt < 5; attempt++ {
		lock, err = uds.LockFile(context.Background(), path, uds.LockOptions{NonBlocking: true})
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			break
		}
		runtime.Gosched()
	}
	if err != nil {
		if errors.Is(err, uds.ErrLockBusy) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return &slotLock{lock: lock}, true, nil
}

func unlockSlotFile(l *slotLock) {
	if l == nil || l.lock == nil {
		return
	}
	_ = l.lock.Unlock()
}
