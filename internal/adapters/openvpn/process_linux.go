package openvpn

import "syscall"

// childAttributes detaches the child from the terminal, so Ctrl+C reaches only
// the controller, and has the kernel stop the child if the controller dies.
func childAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGTERM}
}
