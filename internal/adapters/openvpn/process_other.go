//go:build !linux

package openvpn

import (
	"errors"
	"syscall"
)

func childAttributes() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

func bindToDevice(uintptr, string) error {
	return errors.New("binding to an interface is only supported on Linux")
}
