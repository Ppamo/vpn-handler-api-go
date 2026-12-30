// Package filesystem reads the trusted local files the controller depends on.
package filesystem

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

const maxFileSize = 1 << 20

// CheckTrusted requires info to belong to root or the current user and to be
// writable by its owner only.
func CheckTrusted(info fs.FileInfo) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("mode %04o allows writes by group or others", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("owned by untrusted uid %d", st.Uid)
	}
	return nil
}

// ReadTrusted reads a small regular file, refusing symlinks and files that
// other users could have modified.
func ReadTrusted(path string) ([]byte, error) { return read(path, false) }

// ReadSecret is ReadTrusted for files that only their owner may read.
func ReadSecret(path string) ([]byte, error) { return read(path, true) }

func read(path string, secret bool) ([]byte, error) {
	// O_NONBLOCK keeps a FIFO at this path from blocking the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if err := CheckTrusted(info); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if secret && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: mode %04o must not grant access to group or others", path, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("%s: file is too large", path)
	}
	return data, nil
}

// CheckCredentials verifies that path holds a username and a password on
// separate lines. Errors never include file contents.
func CheckCredentials(path string) error {
	data, err := ReadSecret(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if len(lines) != 2 || strings.TrimSpace(lines[0]) == "" || strings.TrimSpace(lines[1]) == "" {
		return fmt.Errorf("%s: expected a username and a password on separate lines", path)
	}
	return nil
}

// ReadToken loads the API bearer token. Errors never include file contents.
func ReadToken(path string) (string, error) {
	data, err := ReadSecret(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimRight(string(data), "\r\n")
	if len(token) < 32 {
		return "", fmt.Errorf("%s: token must have at least 32 characters", path)
	}
	for _, r := range token {
		if r <= ' ' || r > '~' {
			return "", errors.New(path + ": token must be a single line of printable ASCII without spaces")
		}
	}
	return token, nil
}
