package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestExampleConfigMatchesDefaults(t *testing.T) {
	data, err := os.ReadFile("../../configs/api.example.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "api.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want := defaultConfig()
	if got.Listen != want.Listen || got.Interface != want.Interface || got.PublicIPEndpoint != want.PublicIPEndpoint ||
		got.RuntimeDirectory != want.RuntimeDirectory || got.ConnectionTimeoutSeconds != want.ConnectionTimeoutSeconds {
		t.Errorf("got %+v", got)
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, content := range []string{
		`{"listen":"0.0.0.0:8080"}`, `{"listen":"localhost:8080"}`, `{"listen":"192.168.1.5:80"}`,
		`{"connection_timeout_seconds":0}`, `{"shutdown_timeout_seconds":-1}`, `{"interface":"eth0"}`,
		`{"interface":"tun0; rm"}`, `{"openvpn_binary":"openvpn"}`, `{"allowed_countries":["deu"]}`,
		`{"public_ip_endpoint":"http://api.ipify.org"}`, `{"log_level":"trace"}`, `{"unknown":1}`, `{} {}`, ``,
		`{"vpn_type":"ipsec"}`, `{"vpn_type":"wireguard"}`, `{"interface":"wg0"}`,
		`{"vpn_type":"wireguard","interface":"wg0","wireguard_address":"10.5.0.2"}`,
		`{"vpn_type":"wireguard","interface":"wg0","wireguard_dns":"dns.example"}`,
		`{"vpn_type":"wireguard","interface":"wg0","tunnel_down_command":["pkill"]}`,
		`{"tunnel_down_command":["/bin/true"]}`, `{"auto_connect_country":"chile"}`,
	} {
		path := filepath.Join(t.TempDir(), "api.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); err == nil {
			t.Errorf("accepted %s", content)
		}
	}
}

func TestExampleWireGuardConfig(t *testing.T) {
	data, err := os.ReadFile("../../configs/api.wireguard.example.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "api.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VPNType != vpnWireGuard || cfg.dns.String() != "103.86.96.100" || cfg.AutoConnectCountry != "" {
		t.Errorf("got %+v", cfg)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// TestRun wires the whole program around a fake OpenVPN that never creates a
// tunnel: attempts have to time out, and shutdown has to clean up mid-attempt.
func TestRun(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if err := os.Mkdir(filepath.Join(dir, "servers"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("servers/de1.nordvpn.com.udp.ovpn", "client\nproto udp\nremote 192.0.2.1 1194\n", 0o600)
	runtimeDir := filepath.Join(dir, "run")
	settings, _ := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "openvpn_binary": write("openvpn", "#!/bin/sh\nexec sleep 300\n", 0o700),
		"servers_directory": filepath.Join(dir, "servers"), "credentials_file": write("credentials", "someuser\nsomepass\n", 0o600),
		"token_file": write("token", token+"\n", 0o600), "runtime_directory": runtimeDir, "interface": "tun987",
		"connection_timeout_seconds": 1, "shutdown_timeout_seconds": 2, "log_level": "debug",
	})
	configPath := write("api.json", string(settings), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &syncBuffer{}
	addresses, result := make(chan net.Addr, 1), make(chan error, 1)
	go func() { result <- run(ctx, configPath, logs, func(a net.Addr) { addresses <- a }) }()
	var base string
	select {
	case a := <-addresses:
		base = "http://" + a.String()
	case err := <-result:
		t.Fatal(err)
	}
	call := func(method, path, body string) (int, string) {
		r, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			return 0, err.Error()
		}
		defer response.Body.Close()
		data, _ := io.ReadAll(response.Body)
		return response.StatusCode, strings.TrimSpace(string(data))
	}

	if code, body := call("GET", "/v1/status", ""); code != 200 || body != `{"status":"disconnected"}` {
		t.Errorf("initial status: %d %s", code, body)
	}
	if info, err := os.Stat(runtimeDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("runtime directory: %v, %v", info, err)
	}
	if code, body := call("POST", "/v1/connect", `{"country":"de"}`); code != 504 {
		t.Errorf("connect: %d %s", code, body)
	}

	go call("POST", "/v1/connect", `{"country":"de"}`)
	pidFile := filepath.Join(runtimeDir, "openvpn.pid")
	var pid int
	for deadline := time.Now().Add(5 * time.Second); pid == 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if data, err := os.ReadFile(pidFile); err == nil {
			json.Unmarshal(data, &pid)
		}
	}
	if pid == 0 {
		t.Fatal("no child was started")
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("shutdown hangs")
	}
	if syscall.Kill(pid, 0) == nil {
		t.Errorf("process %d is orphaned", pid)
	}
	if _, err := os.Stat(runtimeDir); !os.IsNotExist(err) {
		t.Errorf("runtime directory was left behind: %v", err)
	}
	for _, secret := range []string{token, "someuser", "somepass", "Bearer"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logs contain %q", secret)
		}
	}
}
