package network

import "syscall"

// bindToDevice restricts a socket to one network interface.
func bindToDevice(fd uintptr, name string) error {
	return syscall.BindToDevice(int(fd), name)
}
