package http

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ppamo/vpn-handler-api-go/internal/application"
	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
	"github.com/Ppamo/vpn-handler-api-go/internal/testsupport"
)

const token = "0123456789abcdef0123456789abcdef"

func newAPI() (http.Handler, *testsupport.VPN) {
	vpn := &testsupport.VPN{}
	service := application.NewService(vpn, testsupport.Servers, application.UniformPolicy{})
	return NewHandler(service, token, slog.New(slog.NewTextHandler(io.Discard, nil))), vpn
}

func call(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: response is not a JSON object: %q", method, path, w.Body)
	}
	return w.Code, out, strings.TrimSpace(w.Body.String())
}

func TestAuthenticationOnEveryRoute(t *testing.T) {
	h, vpn := newAPI()
	for _, route := range []string{
		"GET /health", "GET /v1/status", "GET /v1/countries", "GET /v1/servers", "POST /v1/connect",
		"POST /v1/rotate", "POST /v1/reconnect", "POST /v1/disconnect", "GET /unknown",
	} {
		method, path, _ := strings.Cut(route, " ")
		for _, header := range []string{"", "Bearer", "Bearer ", "Bearer wrong", "Basic " + token, token, "Bearer " + token + "x"} {
			r := httptest.NewRequest(method, path, strings.NewReader(""))
			if header != "" {
				r.Header.Set("Authorization", header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 401 || !strings.Contains(w.Body.String(), `"error":"unauthorized"`) {
				t.Errorf("%s with %q: %d %s", route, header, w.Code, w.Body)
			}
		}
	}
	if len(vpn.Connects)+vpn.Disconnects != 0 {
		t.Error("unauthorized requests changed the tunnel")
	}
}

func TestReadResponses(t *testing.T) {
	h, _ := newAPI()
	for path, want := range map[string]string{
		"/health":                `{"status":"ok"}`,
		"/v1/status":             `{"status":"disconnected"}`,
		"/v1/countries":          `{"countries":[{"code":"de","servers":2},{"code":"jp","servers":1},{"code":"nl","servers":1}]}`,
		"/v1/servers?country=DE": `{"servers":[{"country":"de","server":"de1.nordvpn.com"},{"country":"de","server":"de2.nordvpn.com"}]}`,
	} {
		if code, _, body := call(t, h, "GET", path, ""); code != 200 || body != want {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if _, out, _ := call(t, h, "GET", "/v1/servers", ""); len(out["servers"].([]any)) != 4 {
		t.Errorf("unfiltered servers: %v", out)
	}
}

func TestLifecycle(t *testing.T) {
	h, _ := newAPI()
	code, out, _ := call(t, h, "POST", "/v1/connect", `{"server":"de1.nordvpn.com"}`)
	if code != 200 || out["status"] != "connected" || out["server"] != "de1.nordvpn.com" ||
		out["public_ip"] != "192.0.2.20" || out["interface"] != "tun0" || out["pid"] != 1342.0 ||
		out["uptime_seconds"] != 0.0 || !strings.HasSuffix(out["connected_at"].(string), "Z") {
		t.Fatalf("connect: %d %v", code, out)
	}
	if _, present := out["previous_country"]; present {
		t.Errorf("connect reports previous_country: %v", out)
	}
	if code, out, _ = call(t, h, "POST", "/v1/reconnect", ""); code != 200 || out["server"] != "de2.nordvpn.com" {
		t.Errorf("reconnect: %d %v", code, out)
	}
	code, out, _ = call(t, h, "POST", "/v1/rotate", `{"countries":["DE","jp"]}`)
	if code != 200 || out["country"] != "jp" || out["previous_country"] != "de" {
		t.Errorf("rotate: %d %v", code, out)
	}
	if _, out, _ = call(t, h, "GET", "/v1/status", ""); out["country"] != "jp" || out["previous_country"] != "de" {
		t.Errorf("status: %v", out)
	}
	for range 2 {
		if code, _, body := call(t, h, "POST", "/v1/disconnect", "{}"); code != 200 || body != `{"status":"disconnected"}` {
			t.Errorf("disconnect: %d %s", code, body)
		}
	}
}

func TestErrors(t *testing.T) {
	for _, tc := range []struct {
		route, body string
		status      int
		code        string
	}{
		{"POST /v1/connect", ``, 400, "invalid_request"},
		{"POST /v1/connect", `{}`, 400, "invalid_request"},
		{"POST /v1/connect", `{"country":"de","server":"de1.nordvpn.com"}`, 400, "invalid_request"},
		{"POST /v1/connect", `{"country":"de","config":"/etc/passwd"}`, 400, "invalid_request"},
		{"POST /v1/connect", `{"country":"de"} {}`, 400, "invalid_request"},
		{"POST /v1/connect", `{"country":"de"`, 400, "invalid_request"},
		{"POST /v1/connect", `{"country":5}`, 400, "invalid_request"},
		{"POST /v1/connect", `{"country":"` + strings.Repeat("a", maxBodyBytes) + `"}`, 400, "invalid_request"},
		{"POST /v1/connect", `{"country":"deu"}`, 400, "invalid_country"},
		{"POST /v1/connect", `{"country":"zz"}`, 404, "unknown_country"},
		{"POST /v1/connect", `{"server":""}`, 400, "invalid_request"},
		{"POST /v1/connect", `{"server":"DE1.nordvpn.com"}`, 404, "unknown_server"},
		{"POST /v1/connect", `{"server":"../de1.nordvpn.com"}`, 404, "unknown_server"},
		{"POST /v1/rotate", `null`, 400, "invalid_request"},
		{"POST /v1/rotate", `[]`, 400, "invalid_request"},
		{"POST /v1/rotate", `{"countries":["d"]}`, 400, "invalid_country"},
		{"POST /v1/rotate", `{"exclude":["de","jp","nl"]}`, 409, "no_alternative"},
		{"POST /v1/reconnect", `{"country":"de"}`, 400, "invalid_request"},
		{"POST /v1/reconnect", ``, 409, "not_connected"},
		{"POST /v1/disconnect", `{"force":true}`, 400, "invalid_request"},
		{"GET /v1/servers?country=zz", ``, 404, "unknown_country"},
		{"GET /v1/servers?country=", ``, 400, "invalid_country"},
		{"GET /v1/servers?contry=de", ``, 400, "invalid_request"},
		{"GET /v1/connect", ``, 405, "method_not_allowed"},
		{"GET /v2/status", ``, 404, "not_found"},
	} {
		h, vpn := newAPI()
		method, path, _ := strings.Cut(tc.route, " ")
		code, out, body := call(t, h, method, path, tc.body)
		if code != tc.status || out["error"] != tc.code || out["message"] == "" {
			t.Errorf("%s %.60s: got %d %s", tc.route, tc.body, code, body)
		}
		if len(vpn.Connects)+vpn.Disconnects != 0 {
			t.Errorf("%s %.60s changed the tunnel", tc.route, tc.body)
		}
	}
}

func TestConnectionFailures(t *testing.T) {
	for err, want := range map[error]int{domain.ErrConnectionFailed: 502, domain.ErrTimeout: 504} {
		h, vpn := newAPI()
		vpn.ConnectErr = err
		if code, _, body := call(t, h, "POST", "/v1/connect", `{"country":"de"}`); code != want {
			t.Errorf("%v: %d %s", err, code, body)
		}
		if _, _, body := call(t, h, "GET", "/v1/status", ""); body != `{"status":"failed"}` {
			t.Errorf("status after failure: %s", body)
		}
	}
}

func TestConcurrentMutationReturns409(t *testing.T) {
	h, vpn := newAPI()
	vpn.Entered, vpn.Release = make(chan struct{}), make(chan struct{})
	done := make(chan int)
	go func() {
		code, _, _ := call(t, h, "POST", "/v1/connect", `{"country":"jp"}`)
		done <- code
	}()
	<-vpn.Entered
	if code, out, _ := call(t, h, "POST", "/v1/rotate", ""); code != 409 || out["error"] != "operation_in_progress" {
		t.Errorf("rotate: %d %v", code, out)
	}
	if code, out, _ := call(t, h, "GET", "/v1/status", ""); code != 200 || out["status"] != "connecting" {
		t.Errorf("status: %d %v", code, out)
	}
	close(vpn.Release)
	if code := <-done; code != 200 {
		t.Errorf("connect: %d", code)
	}
}
