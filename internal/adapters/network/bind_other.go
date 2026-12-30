//go:build !linux

package network

import "errors"

func bindToDevice(uintptr, string) error {
	return errors.New("binding to an interface is only supported on Linux")
}
