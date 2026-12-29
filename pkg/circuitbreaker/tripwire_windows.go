//go:build windows

package circuitbreaker

import (
	"errors"
	"net"
	"syscall"
)

const (
	wsaEintr        syscall.Errno = 10004
	wsaEmfile       syscall.Errno = 10024
	wsaEconnaborted syscall.Errno = 10053
	wsaEnobufs      syscall.Errno = 10055
)

func isTransientAcceptError(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, wsaEconnaborted) ||
		errors.Is(err, wsaEintr) ||
		errors.Is(err, wsaEmfile) ||
		errors.Is(err, wsaEnobufs)
}
