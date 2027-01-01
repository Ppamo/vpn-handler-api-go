package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/testsupport"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfig(t *testing.T) {
	api, other, empty := write(t, "api-token\n"), write(t, "mcp-token\n"), write(t, " \n")
	two := write(t, "secret-one\nsecret-two\n")
	valid := map[string]string{"VPN_API_URL": "http://giger:8080", "VPN_API_TOKEN_FILE": api, "VPN_MCP_TOKEN_FILE": other}
	for name, c := range map[string]struct {
		change map[string]string
		want   string // part of the error, or empty
	}{
		"valid":              {nil, ""},
		"stdio needs less":   {map[string]string{"VPN_MCP_TRANSPORT": "stdio", "VPN_MCP_TOKEN_FILE": ""}, ""},
		"no URL":             {map[string]string{"VPN_API_URL": ""}, "VPN_API_URL is required"},
		"URL without scheme": {map[string]string{"VPN_API_URL": "giger:8080"}, "VPN_API_URL must look like"},
		"URL with password":  {map[string]string{"VPN_API_URL": "http://a:hidden@giger"}, "VPN_API_URL must look like"},
		"no API token":       {map[string]string{"VPN_API_TOKEN_FILE": ""}, "VPN_API_TOKEN_FILE is required"},
		"missing file":       {map[string]string{"VPN_API_TOKEN_FILE": "/nope"}, "no such file"},
		"empty file":         {map[string]string{"VPN_API_TOKEN_FILE": empty}, "is empty"},
		"two tokens":         {map[string]string{"VPN_API_TOKEN_FILE": two}, "must hold one token"},
		"no MCP token":       {map[string]string{"VPN_MCP_TOKEN_FILE": ""}, "VPN_MCP_TOKEN_FILE is required"},
		"same token":         {map[string]string{"VPN_MCP_TOKEN_FILE": api}, "different tokens"},
		"transport":          {map[string]string{"VPN_MCP_TRANSPORT": "sse"}, "VPN_MCP_TRANSPORT must be"},
		"listen":             {map[string]string{"VPN_MCP_LISTEN": "8090"}, "VPN_MCP_LISTEN must be"},
		"listen port":        {map[string]string{"VPN_MCP_LISTEN": ":99999"}, "VPN_MCP_LISTEN must be"},
		"log level":          {map[string]string{"VPN_MCP_LOG_LEVEL": "loud"}, "VPN_MCP_LOG_LEVEL must be"},
	} {
		got, err := loadConfig(func(key string) string {
			if v, ok := c.change[key]; ok {
				return v
			}
			return valid[key]
		})
		if c.want == "" {
			if err != nil || got.apiToken != "api-token" || got.logLevel != slog.LevelInfo {
				t.Errorf("%s: got %+v, %v", name, got, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v", name, err)
			continue
		}
		for _, secret := range []string{"hidden", "secret-", "api-token", "mcp-token"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the message shows a secret: %v", name, err)
			}
		}
	}
	if c, _ := loadConfig(func(k string) string { return valid[k] }); c.listen != "127.0.0.1:8090" || c.transport != "http" {
		t.Errorf("defaults: %+v", c)
	}
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func TestRunServesHTTPUntilStopped(t *testing.T) {
	api := testsupport.NewAPI(t)
	env := map[string]string{
		"VPN_API_URL": api.URL, "VPN_API_TOKEN_FILE": write(t, testsupport.APIToken),
		"VPN_MCP_TOKEN_FILE": write(t, "mcp-token"), "VPN_MCP_LISTEN": "127.0.0.1:0", "VPN_MCP_LOG_LEVEL": "debug",
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	log, done := &buffer{}, make(chan error, 1)
	go func() { done <- run(ctx, func(k string) string { return env[k] }, log) }()

	var address string
	for deadline := time.Now().Add(5 * time.Second); address == ""; time.Sleep(5 * time.Millisecond) {
		if m := regexp.MustCompile(`listen=(\S+)`).FindStringSubmatch(log.String()); m != nil {
			address = m[1]
		} else if time.Now().After(deadline) {
			t.Fatalf("it did not start: %s", log)
		}
	}
	request, _ := http.NewRequest(http.MethodPost, "http://"+address+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vpn_status","arguments":{}}}`))
	request.Header.Set("Authorization", "Bearer mcp-token")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || !strings.Contains(string(body), "The VPN is connected to Germany (de)") {
		t.Errorf("got %d %s", response.StatusCode, body)
	}
	http.DefaultClient.CloseIdleConnections()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("it did not stop")
	}
	if strings.Contains(log.String(), "mcp-token") || strings.Contains(log.String(), testsupport.APIToken) {
		t.Errorf("the log shows a token: %s", log)
	}
}
