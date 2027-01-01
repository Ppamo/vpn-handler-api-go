package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/adapters/countries"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/adapters/mcp"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/adapters/vpnapi"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/application"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/testsupport"
)

const (
	token      = "test-mcp-token"
	stdioURL   = "VPN_MCP_TEST_API_URL"
	shortWait  = 300 * time.Millisecond
	connectedS = "the VPN is connected to Germany (de), server de1234.nordvpn.com, public IP 203.0.113.10, " +
		"connected at 2027-01-01T12:00:00Z, uptime 0 seconds."
)

// TestMain lets this program be the stdio server of its own tests.
func TestMain(m *testing.M) {
	if url := os.Getenv(stdioURL); url != "" {
		log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
		if err := mcp.ServeStdio(context.Background(), newServer(url, log)); err != nil {
			log.Error("stopped", "error", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func newServer(apiURL string, log *slog.Logger) *sdk.Server {
	service := application.NewService(vpnapi.New(apiURL, testsupport.APIToken), countries.Names{})
	service.ChangeWait = shortWait
	return mcp.NewServer(service, "test", log)
}

// buffer collects the log of concurrent requests.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type withToken string

func (t withToken) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(t))
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, transport sdk.Transport) *sdk.ClientSession {
	t.Helper()
	client := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func startHTTP(t *testing.T) (*httptest.Server, *testsupport.API, *buffer) {
	api, log := testsupport.NewAPI(t), &buffer{}
	logger := slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	server := httptest.NewServer(mcp.NewHTTPHandler(newServer(api.URL, logger), token, logger))
	t.Cleanup(server.Close)
	return server, api, log
}

func connectHTTP(t *testing.T) (*sdk.ClientSession, *testsupport.API, *buffer) {
	server, api, log := startHTTP(t)
	return connect(t, &sdk.StreamableClientTransport{
		Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: withToken(token)},
	}), api, log
}

func connectStdio(t *testing.T) (*sdk.ClientSession, *testsupport.API, *buffer) {
	api, log := testsupport.NewAPI(t), &buffer{}
	command := exec.Command(os.Args[0])
	command.Env = append(os.Environ(), stdioURL+"="+api.URL)
	command.Stderr = log
	return connect(t, &sdk.CommandTransport{Command: command}), api, log
}

func overBoth(t *testing.T, test func(*testing.T, *sdk.ClientSession, *testsupport.API, *buffer)) {
	for name, connect := range map[string]func(*testing.T) (*sdk.ClientSession, *testsupport.API, *buffer){
		"http": connectHTTP, "stdio": connectStdio,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			session, api, log := connect(t)
			test(t, session, api, log)
		})
	}
}

// call returns the sentence and the structured data of a result.
func call(t *testing.T, session *sdk.ClientSession, tool string, arguments any) (text string, data map[string]any, isError bool) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &sdk.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if len(result.Content) != 1 {
		t.Fatalf("%s: %d contents", tool, len(result.Content))
	}
	// Decode it again, because the SDK's client has its own type for numbers.
	encoded, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &data); err != nil {
		t.Fatal(err)
	}
	return result.Content[0].(*sdk.TextContent).Text, data, result.IsError
}

type object = map[string]any

func TestToolList(t *testing.T) {
	t.Parallel()
	type hints struct{ readOnly, destructive, idempotent bool }
	want := map[string]struct {
		hints
		properties map[string]string
		required   []any
	}{
		"vpn_status":         {hints{readOnly: true}, nil, nil},
		"vpn_list_countries": {hints{readOnly: true}, nil, nil},
		"vpn_list_servers":   {hints{readOnly: true}, map[string]string{"country": "string"}, []any{"country"}},
		"vpn_connect":        {hints{destructive: true}, map[string]string{"country": "string", "server": "string"}, nil},
		"vpn_change_country": {hints{destructive: true}, map[string]string{"countries": "array", "exclude": "array"}, nil},
		"vpn_change_server":  {hints{destructive: true}, nil, nil},
		"vpn_disconnect":     {hints{destructive: true, idempotent: true}, nil, nil},
	}
	overBoth(t, func(t *testing.T, session *sdk.ClientSession, _ *testsupport.API, _ *buffer) {
		list, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Tools) != len(want) {
			t.Errorf("%d tools", len(list.Tools))
		}
		for _, tool := range list.Tools {
			w, ok := want[tool.Name]
			if !ok {
				t.Errorf("unexpected tool %s", tool.Name)
				continue
			}
			a := tool.Annotations
			got := hints{a.ReadOnlyHint, a.DestructiveHint != nil && *a.DestructiveHint, a.IdempotentHint}
			if got != w.hints {
				t.Errorf("%s: hints %+v", tool.Name, got)
			}
			if got.destructive && !strings.Contains(tool.Description, "breaks the connections") {
				t.Errorf("%s: the description does not warn", tool.Name)
			}
			schema := tool.InputSchema.(object)
			properties, ok := schema["properties"].(object)
			if !ok || schema["type"] != "object" || schema["additionalProperties"] != false {
				t.Errorf("%s: schema %v", tool.Name, schema)
			}
			if len(properties) != len(w.properties) {
				t.Errorf("%s: properties %v", tool.Name, properties)
			}
			for name, kind := range w.properties {
				if p, _ := properties[name].(object); p["type"] != kind {
					t.Errorf("%s: %s is %v", tool.Name, name, p)
				}
			}
			if required, _ := schema["required"].([]any); !slices.Equal(required, w.required) {
				t.Errorf("%s: required %v", tool.Name, required)
			}
			if tool.OutputSchema == nil {
				t.Errorf("%s: no output schema", tool.Name)
			}
		}
	})
}

func TestResults(t *testing.T) {
	t.Parallel()
	de := object{"code": "de", "name": "Germany"}
	connected := object{
		"status": "connected", "country": de, "server": "de1234.nordvpn.com", "public_ip": "203.0.113.10",
		"connected_at": "2027-01-01T12:00:00Z", "uptime_seconds": 0.0,
	}
	overBoth(t, func(t *testing.T, session *sdk.ClientSession, _ *testsupport.API, _ *buffer) {
		for _, c := range []struct {
			tool      string
			arguments any
			data      object
			text      string
		}{
			{"vpn_status", nil, object{"connection": connected}, "T" + connectedS[1:]},
			{"vpn_list_countries", object{}, object{"countries": []any{
				object{"code": "de", "name": "Germany", "servers": 2.0},
				object{"code": "nl", "name": "Netherlands", "servers": 1.0},
				object{"code": "uk", "name": "United Kingdom", "servers": 1.0},
			}}, "The VPN can use 3 countries: Germany (de) with 2 servers, Netherlands (nl) with 1 server, United Kingdom (uk) with 1 server."},
			{"vpn_list_servers", object{"country": "Germany"}, object{
				"country": de, "total": 2.0, "servers": []any{"de1.nordvpn.com", "de2.nordvpn.com"},
			}, "Germany (de) has 2 servers: de1.nordvpn.com, de2.nordvpn.com."},
			{"vpn_connect", object{"country": "de"}, object{"outcome": "completed", "connection": connected},
				"The change is completed: " + connectedS},
			{"vpn_change_country", object{"exclude": []string{"gb"}}, object{"outcome": "completed", "connection": object{
				"status": "connected", "previous_country": de, "country": object{"code": "nl", "name": "Netherlands"},
				"server": "nl1.nordvpn.com",
			}}, "The change is completed: the VPN is connected to Netherlands (nl), server nl1.nordvpn.com, previous country Germany (de)."},
			{"vpn_change_server", nil, object{"outcome": "completed", "connection": connected}, "The change is completed: " + connectedS},
			{"vpn_disconnect", nil, object{"outcome": "completed", "connection": object{"status": "disconnected"}},
				"The change is completed: the VPN is disconnected."},
		} {
			text, data, isError := call(t, session, c.tool, c.arguments)
			if isError || text != c.text || !reflect.DeepEqual(data, c.data) {
				t.Errorf("%s: error %v\ngot  %s\nwant %s\ngot  %v\nwant %v", c.tool, isError, text, c.text, data, c.data)
			}
		}
	})
}

func TestInvalidInputReachesNothing(t *testing.T) {
	t.Parallel()
	session, api, _ := connectHTTP(t)
	for _, c := range []struct {
		tool      string
		arguments object
	}{
		{"vpn_status", object{"verbose": true}},
		{"vpn_disconnect", object{"country": "de"}},
		{"vpn_connect", object{}},
		{"vpn_connect", object{"country": "de", "server": "de1.nordvpn.com"}},
		{"vpn_connect", object{"country": "de", "city": "Berlin"}},
		{"vpn_connect", object{"country": 5}},
		{"vpn_connect", object{"country": "Narnia"}},
		{"vpn_change_country", object{"exclude": "nl"}},
		{"vpn_change_country", object{"exclude": []string{"Narnia"}}},
		{"vpn_change_country", object{"countries": []string{"de", "Narnia"}}},
		{"vpn_list_servers", object{}},
	} {
		if text, _, isError := call(t, session, c.tool, c.arguments); !isError {
			t.Errorf("%s %v: accepted: %s", c.tool, c.arguments, text)
		}
	}
	if changes := api.Changes(); len(changes) != 0 {
		t.Errorf("sent %q", changes)
	}
}

func TestChangesWithoutReplyAreSentOnce(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		answer  http.HandlerFunc
		status  string
		outcome string
	}{
		{testsupport.Hang, "rotating", "in_progress"},
		{testsupport.LoseReply, "connected", "unknown"},
		{testsupport.LoseReply, "disconnecting", "in_progress"},
	} {
		session, api, _ := connectHTTP(t)
		api.Set("/v1/rotate", c.answer)
		api.Set("/v1/status", testsupport.Answer(200, `{"status":"`+c.status+`"}`))
		_, data, isError := call(t, session, "vpn_change_country", nil)
		want := object{"outcome": c.outcome, "connection": object{"status": c.status}}
		if isError || !reflect.DeepEqual(data, want) {
			t.Errorf("error %v, got %v, want %v", isError, data, want)
		}
		if changes := api.Changes(); len(changes) != 1 {
			t.Errorf("sent %q", changes)
		}
	}
}

func post(t *testing.T, url string, headers map[string]string) (status int, body string) {
	t.Helper()
	message, _ := json.Marshal(object{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": object{"name": "vpn_disconnect", "arguments": object{}}})
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(data)
}

func TestAccess(t *testing.T) {
	t.Parallel()
	server, api, _ := startHTTP(t)
	right := "Bearer " + token
	for _, c := range []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"no token", nil, 401},
		{"wrong token", map[string]string{"Authorization": "Bearer nope"}, 401},
		{"longer token", map[string]string{"Authorization": right + "x"}, 401},
		{"the API's token", map[string]string{"Authorization": "Bearer " + testsupport.APIToken}, 401},
		{"other scheme", map[string]string{"Authorization": "Basic " + token}, 401},
		{"web page", map[string]string{"Authorization": right, "Origin": "http://evil.example"}, 403},
		{"web page, by browser header", map[string]string{"Authorization": right, "Sec-Fetch-Site": "cross-site"}, 403},
	} {
		if status, body := post(t, server.URL+"/mcp", c.headers); status != c.want {
			t.Errorf("%s: got %d %s", c.name, status, body)
		}
	}
	if got := api.Requests(); len(got) != 0 {
		t.Errorf("the API received %q", got)
	}
	// The same request works with the right token, so the checks above mean something.
	if status, body := post(t, server.URL+"/mcp", map[string]string{"Authorization": right}); status != 200 || len(api.Changes()) != 1 {
		t.Errorf("right token: got %d %s", status, body)
	}

	response, err := http.Get(server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, _ := io.ReadAll(response.Body); response.StatusCode != 200 || string(body) != "ok\n" {
		t.Errorf("healthz: %d %q", response.StatusCode, body)
	}
}

func TestNothingShowsSecrets(t *testing.T) {
	t.Parallel()
	overBoth(t, func(t *testing.T, session *sdk.ClientSession, api *testsupport.API, log *buffer) {
		var shown strings.Builder
		for _, answer := range []http.HandlerFunc{
			testsupport.Answer(200, `{"status":"connected"}`),
			testsupport.Answer(401, `{"error":"unauthorized"}`),
			testsupport.Answer(500, `{"error":"internal_error"}`),
			testsupport.Answer(502, `{"error":"connection_failed"}`),
			testsupport.LoseReply,
		} {
			api.Set("/v1/reconnect", answer)
			api.Set("/v1/status", answer)
			for _, tool := range []string{"vpn_change_server", "vpn_status"} {
				text, data, _ := call(t, session, tool, nil)
				structured, _ := json.Marshal(data)
				shown.WriteString(text + string(structured) + "\n")
			}
		}
		if strings.Contains(shown.String(), strings.TrimPrefix(api.URL, "http://")) {
			t.Errorf("the results show the address of the API:\n%s", shown.String())
		}
		if !strings.Contains(log.String(), "tool failed") {
			t.Errorf("the log is missing:\n%s", log)
		}
		for _, secret := range []string{token, testsupport.APIToken} {
			if strings.Contains(shown.String(), secret) || strings.Contains(log.String(), secret) {
				t.Errorf("%s is visible:\n%s\n%s", secret, shown.String(), log)
			}
		}
	})
}
