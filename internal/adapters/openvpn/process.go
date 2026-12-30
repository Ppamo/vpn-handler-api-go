package openvpn

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// process is one owned OpenVPN child.
type process struct {
	cmd  *exec.Cmd
	pid  int
	out  *output
	done chan struct{} // closed once the child is reaped
	err  error         // exit result, readable after done is closed
}

// startProcess launches cmd and reaps it in the background. The PID file exists
// for exactly as long as the child does.
func startProcess(cmd *exec.Cmd, pidFile string, log *slog.Logger) (*process, error) {
	p := &process{cmd: cmd, out: &output{log: log}, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = p.out, p.out
	cmd.SysProcAttr = childAttributes()
	// Do not wait forever for a grandchild that keeps the output pipe open.
	cmd.WaitDelay = 2 * time.Second

	started := make(chan error, 1)
	go func() {
		// Linux delivers the parent-death signal when the thread that started
		// the child exits, so that thread has to live as long as the child.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		p.pid = cmd.Process.Pid
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(p.pid)+"\n"), 0o600); err != nil {
			log.Warn("could not write PID file", "error", err)
		}
		started <- nil
		p.err = cmd.Wait()
		if err := os.Remove(pidFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warn("could not remove PID file", "error", err)
		}
		close(p.done)
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return p, nil
}

func (p *process) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// stop terminates and reaps the child, forcing it after grace.
func (p *process) stop(grace time.Duration, log *slog.Logger) error {
	if p.exited() {
		return nil
	}
	// Errors mean that the child is already gone; done settles it either way.
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	if p.wait(grace) {
		return nil
	}
	log.Warn("OpenVPN ignored SIGTERM, killing it", "pid", p.pid)
	_ = p.cmd.Process.Kill()
	if p.wait(grace + p.cmd.WaitDelay) {
		return nil
	}
	return fmt.Errorf("process %d could not be reaped", p.pid)
}

func (p *process) wait(limit time.Duration) bool {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-p.done:
		return true
	case <-timer.C:
		return false
	}
}

const (
	tailLines     = 15
	maxLineLength = 4096
)

// output logs the child's lines at debug level and keeps the most recent ones
// to explain failures.
type output struct {
	log  *slog.Logger
	mu   sync.Mutex
	buf  []byte
	tail []string
}

func (o *output) Write(data []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.buf = append(o.buf, data...)
	for {
		end := bytes.IndexByte(o.buf, '\n')
		if end < 0 {
			if len(o.buf) <= maxLineLength {
				return len(data), nil
			}
			end = len(o.buf) - 1
		}
		line := string(bytes.TrimSpace(o.buf[:end+1]))
		o.buf = o.buf[end+1:]
		if line == "" {
			continue
		}
		o.log.Debug("openvpn", "line", line)
		o.tail = append(o.tail, line)
		if len(o.tail) > tailLines {
			o.tail = o.tail[1:]
		}
	}
}

func (o *output) recent() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.tail...)
}
