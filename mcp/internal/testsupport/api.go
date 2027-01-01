package testsupport

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// APIToken is the token that API accepts.
const APIToken = "test-api-token"

// API is a fake control API over HTTP with de, nl and uk.
type API struct {
	URL string

	mu       sync.Mutex
	answers  map[string]http.HandlerFunc
	requests []string
}

// NewAPI starts the API. It stops when the test ends.
func NewAPI(t testing.TB) *API {
	connected := `{"status":"connected","country":"de","server":"de1234.nordvpn.com","public_ip":"203.0.113.10",` +
		`"interface":"wg0","connected_at":"2027-01-01T12:00:00Z","uptime_seconds":0}`
	a := &API{answers: map[string]http.HandlerFunc{
		"/v1/status":     Answer(200, connected),
		"/v1/countries":  Answer(200, `{"countries":[{"code":"de","servers":2},{"code":"nl","servers":1},{"code":"uk","servers":1}]}`),
		"/v1/servers":    Answer(200, `{"servers":[{"country":"de","server":"de2.nordvpn.com"},{"country":"de","server":"de1.nordvpn.com"}]}`),
		"/v1/connect":    Answer(200, connected),
		"/v1/rotate":     Answer(200, `{"status":"connected","previous_country":"de","country":"nl","server":"nl1.nordvpn.com"}`),
		"/v1/reconnect":  Answer(200, connected),
		"/v1/disconnect": Answer(200, `{"status":"disconnected"}`),
	}}
	server := httptest.NewServer(a)
	t.Cleanup(server.Close)
	a.URL = server.URL
	return a
}

// Answer returns a fixed JSON answer.
func Answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// Hang never answers. It returns when the client gives up.
func Hang(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

// LoseReply closes the connection instead of answering.
func LoseReply(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

// Set replaces the answer of a path.
func (a *API) Set(path string, answer http.HandlerFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answers[path] = answer
}

// Requests lists what was received with a valid token, such as
// `POST /v1/connect {"country":"de"}`.
func (a *API) Requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.requests...)
}

// Changes lists the requests that change the connection.
func (a *API) Changes() []string {
	var out []string
	for _, r := range a.Requests() {
		if r[:4] == http.MethodPost {
			out = append(out, r)
		}
	}
	return out
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+APIToken {
		Answer(401, `{"error":"unauthorized","message":"A valid bearer token is required."}`)(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	entry := r.Method + " " + r.URL.RequestURI()
	if len(body) > 0 {
		entry += " " + string(body)
	}
	a.mu.Lock()
	a.requests = append(a.requests, entry)
	answer, ok := a.answers[r.URL.Path]
	a.mu.Unlock()
	if !ok {
		answer = Answer(404, `{"error":"not_found","message":"The requested path does not exist."}`)
	}
	answer(w, r)
}
