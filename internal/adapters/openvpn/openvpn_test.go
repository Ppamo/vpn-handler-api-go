package openvpn

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

const goodProfile = `client
dev tun
proto udp
remote 192.0.2.1 1194
auth-user-pass
<ca>
up looks-like-a-directive-but-is-inline-data
</ca>
`

// fakeNetwork pretends that the tunnel is up while the PID file exists.
type fakeNetwork struct {
	pidFile  string
	noRoute  atomic.Bool
	foreign  atomic.Bool
	publicIP func(context.Context) (netip.Addr, error)
}

func (n *fakeNetwork) up() bool { _, err := os.Stat(n.pidFile); return err == nil }

func (n *fakeNetwork) InterfaceExists(string) (bool, error) { return n.foreign.Load() || n.up(), nil }
func (n *fakeNetwork) Address(string) (netip.Addr, bool) {
	return netip.MustParseAddr("10.8.0.2"), n.up()
}
func (n *fakeNetwork) RoutesFrom(netip.Addr) bool { return !n.noRoute.Load() }
func (n *fakeNetwork) PublicIP(ctx context.Context, _ string, _ netip.Addr, _ string) (netip.Addr, error) {
	return n.publicIP(ctx)
}

type fixture struct {
	*Client
	net  *fakeNetwork
	dir  string
	args string
}

// setup returns a client whose OpenVPN binary is the given shell script body.
func setup(t *testing.T, script string) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{dir: dir, args: filepath.Join(dir, "args")}
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	f.net = &fakeNetwork{
		pidFile:  filepath.Join(dir, "openvpn.pid"),
		publicIP: func(context.Context) (netip.Addr, error) { return netip.MustParseAddr("192.0.2.20"), nil },
	}
	f.Client = New(Config{
		Binary:            write("openvpn", "#!/bin/sh\necho \"$@\" > "+f.args+"\n"+script+"\n", 0o700),
		CredentialsFile:   write("credentials", "user\npass\n", 0o600),
		PIDFile:           f.net.pidFile,
		Interface:         "tun0",
		ConnectionTimeout: 5 * time.Second,
		ShutdownTimeout:   2 * time.Second,
		PublicIPEndpoint:  "https://ip.invalid",
	}, f.net, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { f.Disconnect(context.Background()) })
	return f
}

func (f *fixture) server(t *testing.T, name string) domain.Server {
	t.Helper()
	path := filepath.Join(f.dir, name+".ovpn")
	if err := os.WriteFile(path, []byte(goodProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	return domain.Server{Country: name[:2], Name: name, Profile: path}
}

func (f *fixture) status() domain.Connection { c, _ := f.Status(context.Background()); return c }

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if condition() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// waitReady waits until the script has installed its signal handler.
func (f *fixture) waitReady(t *testing.T) {
	t.Helper()
	eventually(t, "the child's signal handler", func() bool {
		_, err := os.Stat(filepath.Join(f.dir, "ready"))
		return err == nil
	})
}

func (f *fixture) assertClean(t *testing.T, pid int) {
	t.Helper()
	if pid != 0 && alive(pid) {
		t.Errorf("process %d is orphaned", pid)
	}
	if f.net.up() {
		t.Error("PID file was left behind")
	}
}

func TestConnectReplaceDisconnect(t *testing.T) {
	t.Parallel()
	f := setup(t, "exec sleep 300")
	ctx, cancel := context.WithCancel(context.Background())
	first := f.server(t, "de1.nordvpn.com")
	if err := f.Validate(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := f.Connect(ctx, first); err != nil {
		t.Fatal(err)
	}
	cancel() // the tunnel must outlive the context of the request
	one := f.status()
	if one.Status != domain.StatusConnected || one.PublicIP != "192.0.2.20" || one.Interface != "tun0" || !alive(one.PID) || one.ConnectedAt.IsZero() {
		t.Fatalf("got %+v", one)
	}
	var args []byte
	eventually(t, "the child's arguments", func() bool { args, _ = os.ReadFile(f.args); return len(args) > 0 })
	want := "--config " + first.Profile + " --dev tun0 --dev-type tun --auth-user-pass " + f.cfg.CredentialsFile + " --script-security 1 --verb 3"
	if strings.TrimSpace(string(args)) != want {
		t.Errorf("arguments:\n%s\nwant:\n%s", args, want)
	}

	second := f.server(t, "jp1.nordvpn.com")
	if err := f.Validate(context.Background(), second); err != nil {
		t.Fatalf("own interface must not block a replacement: %v", err)
	}
	if err := f.Connect(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	two := f.status()
	if two.Server != "jp1.nordvpn.com" || two.PID == one.PID || alive(one.PID) || !alive(two.PID) {
		t.Fatalf("got %+v after %+v", two, one)
	}
	for range 2 {
		if err := f.Disconnect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := f.status(); got != (domain.Connection{Status: domain.StatusDisconnected}) {
			t.Errorf("got %+v", got)
		}
	}
	f.assertClean(t, two.PID)
}

func TestReplacingReportsRotating(t *testing.T) {
	t.Parallel()
	f := setup(t, `trap 'sleep 1; exit 0' TERM; echo > "$(dirname "$0")/ready"; while :; do sleep 0.1; done`)
	if err := f.Connect(context.Background(), f.server(t, "de1.nordvpn.com")); err != nil {
		t.Fatal(err)
	}
	f.waitReady(t)
	next := f.server(t, "jp1.nordvpn.com")
	done := make(chan error)
	go func() { done <- f.Connect(context.Background(), next) }()
	eventually(t, "rotating", func() bool { return f.status().Status == domain.StatusRotating })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestStubbornChildIsKilled(t *testing.T) {
	t.Parallel()
	f := setup(t, `trap '' TERM; echo > "$(dirname "$0")/ready"; while :; do sleep 0.1; done`)
	f.cfg.ShutdownTimeout = 300 * time.Millisecond
	if err := f.Connect(context.Background(), f.server(t, "de1.nordvpn.com")); err != nil {
		t.Fatal(err)
	}
	f.waitReady(t)
	pid := f.status().PID
	if err := f.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.assertClean(t, pid)
}

func TestUnexpectedExit(t *testing.T) {
	t.Parallel()
	f := setup(t, "exec sleep 300")
	if err := f.Connect(context.Background(), f.server(t, "de1.nordvpn.com")); err != nil {
		t.Fatal(err)
	}
	pid := f.status().PID
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, "failed status", func() bool { return f.status().Status == domain.StatusFailed })
	if got := f.status(); got != (domain.Connection{Status: domain.StatusFailed}) {
		t.Errorf("stale fields: %+v", got)
	}
	f.assertClean(t, pid)
	if err := f.Connect(context.Background(), f.server(t, "de1.nordvpn.com")); err != nil {
		t.Errorf("connect after failure: %v", err)
	}
}

func TestFailedAttemptsLeaveNoChild(t *testing.T) {
	hang := func(ctx context.Context) (netip.Addr, error) { <-ctx.Done(); return netip.Addr{}, ctx.Err() }
	refuse := func(context.Context) (netip.Addr, error) { return netip.Addr{}, errors.New("refused") }
	for name, tc := range map[string]struct {
		script  string
		prepare func(*fixture)
		cancel  bool
		want    error
	}{
		"early exit":       {"echo AUTH_FAILED; exit 1", func(f *fixture) { f.net.noRoute.Store(true) }, false, domain.ErrConnectionFailed},
		"no route":         {"exec sleep 300", func(f *fixture) { f.net.noRoute.Store(true) }, false, domain.ErrTimeout},
		"public IP hangs":  {"exec sleep 300", func(f *fixture) { f.net.publicIP = hang }, false, domain.ErrTimeout},
		"public IP fails":  {"exec sleep 300", func(f *fixture) { f.net.publicIP = refuse }, false, domain.ErrConnectionFailed},
		"shutdown":         {"exec sleep 300", func(f *fixture) { f.net.noRoute.Store(true) }, true, domain.ErrConnectionFailed},
		"interface in use": {"exec sleep 300", func(f *fixture) { f.net.foreign.Store(true) }, false, domain.ErrTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := setup(t, `echo $$ > "$(dirname "$0")/child"; `+tc.script)
			tc.prepare(f)
			if tc.want == domain.ErrTimeout {
				f.cfg.ConnectionTimeout = 700 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				time.AfterFunc(500*time.Millisecond, cancel)
			}
			if err := f.Connect(ctx, f.server(t, "de1.nordvpn.com")); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
			if got := f.status(); got != (domain.Connection{Status: domain.StatusFailed}) {
				t.Errorf("got %+v", got)
			}
			pid := 0
			if data, err := os.ReadFile(filepath.Join(f.dir, "child")); err == nil {
				pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
			} else if name != "interface in use" {
				t.Error("the child never ran")
			}
			f.assertClean(t, pid)
		})
	}
}

func TestValidateRejects(t *testing.T) {
	t.Parallel()
	f := setup(t, "exec sleep 300")
	good := f.server(t, "de1.nordvpn.com")
	expect := func(name string, server domain.Server) {
		t.Helper()
		if err := f.Validate(context.Background(), server); !errors.Is(err, domain.ErrInvalidProfile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.net.foreign.Store(true)
	expect("foreign interface", good)
	f.net.foreign.Store(false)
	expect("missing profile", domain.Server{Name: "x", Profile: filepath.Join(f.dir, "missing")})
	if err := os.Chmod(good.Profile, 0o666); err != nil {
		t.Fatal(err)
	}
	expect("writable profile", good)
}

func TestCheckProfile(t *testing.T) {
	if err := checkProfile([]byte(strings.ReplaceAll(goodProfile, "\n", "\r\n"))); err != nil {
		t.Error(err)
	}
	for name, text := range map[string]string{
		"script":       goodProfile + "up /tmp/x\n",
		"dashes":       goodProfile + "--plugin /tmp/x.so\n",
		"quoted":       goodProfile + "\"up\" /tmp/x\n",
		"management":   goodProfile + "management 127.0.0.1 7505\n",
		"daemon":       goodProfile + "daemon\n",
		"in block":     goodProfile + "<connection>\nup /tmp/x\n</connection>\n",
		"tcp":          strings.Replace(goodProfile, "proto udp", "proto tcp", 1),
		"no client":    strings.Replace(goodProfile, "client", "", 1),
		"no remote":    strings.Replace(goodProfile, "remote", "#", 1),
		"unterminated": goodProfile + "<key>\nabc\n",
	} {
		if checkProfile([]byte(text)) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestFetchPublicIP(t *testing.T) {
	body, status := "", 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer server.Close()
	for _, tc := range []struct {
		body   string
		status int
		ok     bool
	}{
		{"192.0.2.20\n", 200, true}, {"192.0.2.20", 500, false}, {"2001:db8::1", 200, false},
		{"10.0.0.1", 200, false}, {"127.0.0.1", 200, false}, {"<html>", 200, false}, {"", 200, false},
	} {
		body, status = tc.body, tc.status
		ip, err := fetchPublicIP(context.Background(), &net.Dialer{}, server.URL)
		if (err == nil) != tc.ok || tc.ok && ip.String() != "192.0.2.20" {
			t.Errorf("%q %d: %v, %v", tc.body, tc.status, ip, err)
		}
	}
}
