//go:build !windows

package session

import (
	"context"
	"errors"
	"os"
	"runtime"

	"github.com/bonjoski/kit/uds"
)

// FileLock represents an advisory OS-level inter-process file lock backed by github.com/bonjoski/kit/uds.
type FileLock struct {
	lock *uds.FileLock
}

// AcquireFileLock acquires an exclusive advisory flock inside an os.OpenRoot-confined directory.
func AcquireFileLock(lockPath string) (*FileLock, error) {
	var (
		lock *uds.FileLock
		err  error
	)
	// Retry transient ENOENT from concurrent Darwin APFS openat(O_CREAT|O_NOFOLLOW) races.
	for attempt := 0; attempt < 5; attempt++ {
		lock, err = uds.LockFile(context.Background(), lockPath, uds.LockOptions{})
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			break
		}
		runtime.Gosched()
	}
	if err != nil {
		return nil, err
	}
	return &FileLock{lock: lock}, nil
}

// Release releases the advisory flock and closes the lockfile descriptor.
func (l *FileLock) Release() error {
	if l == nil || l.lock == nil {
		return nil
	}
	return l.lock.Unlock()
}
