//go:build !linux

package openvpn

import "syscall"

func childAttributes() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
