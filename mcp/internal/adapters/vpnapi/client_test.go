package vpnapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/ports"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/testsupport"
)

var _ ports.VPNController = (*Client)(nil)

func newClient(t *testing.T) (*Client, *testsupport.API) {
	api := testsupport.NewAPI(t)
	return New(api.URL+"/", testsupport.APIToken), api
}

func TestRequests(t *testing.T) {
	c, api := newClient(t)
	ctx := t.Context()
	calls := []struct {
		want string
		call func() error
	}{
		{"GET /v1/status", func() error { _, err := c.Status(ctx); return err }},
		{"GET /v1/countries", func() error { _, err := c.Countries(ctx); return err }},
		{"GET /v1/servers?country=de", func() error { _, err := c.Servers(ctx, "de"); return err }},
		{`POST /v1/connect {"country":"de"}`, func() error { _, err := c.ConnectCountry(ctx, "de"); return err }},
		{`POST /v1/connect {"server":"de1"}`, func() error { _, err := c.ConnectServer(ctx, "de1"); return err }},
		{`POST /v1/rotate {}`, func() error { _, err := c.ChangeCountry(ctx, domain.CountryFilters{}); return err }},
		{`POST /v1/rotate {"countries":["de"],"exclude":["nl"]}`, func() error {
			_, err := c.ChangeCountry(ctx, domain.CountryFilters{Countries: []string{"de"}, Exclude: []string{"nl"}})
			return err
		}},
		{`POST /v1/reconnect {}`, func() error { _, err := c.ChangeServer(ctx); return err }},
		{`POST /v1/disconnect {}`, func() error { _, err := c.Disconnect(ctx); return err }},
	}
	var want []string
	for _, call := range calls {
		want = append(want, call.want)
		if err := call.call(); err != nil {
			t.Errorf("%s: %v", call.want, err)
		}
	}
	if got := api.Requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestAnswers(t *testing.T) {
	c, _ := newClient(t)
	zero := int64(0)
	got, err := c.Status(t.Context())
	want := domain.Connection{
		Status: domain.StatusConnected, Country: domain.Country{Code: "de"}, Server: "de1234.nordvpn.com",
		PublicIP: "203.0.113.10", ConnectedAt: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC), UptimeSeconds: &zero,
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v", got, err)
	}
	countries, err := c.Countries(t.Context())
	if err != nil || len(countries) != 3 || countries[0].Code != "de" || countries[0].Servers != 2 {
		t.Errorf("got %+v, %v", countries, err)
	}
	servers, err := c.Servers(t.Context(), "de")
	if err != nil || !reflect.DeepEqual(servers, []string{"de2.nordvpn.com", "de1.nordvpn.com"}) {
		t.Errorf("got %q, %v", servers, err)
	}
}

func TestErrors(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{400, `{"error":"invalid_request","message":"The server must not be empty."}`, "The input is not valid: The server must not be empty."},
		{400, ``, "The input is not valid."},
		{401, `{"error":"unauthorized"}`, domain.ErrUnauthorized.Error()},
		{404, `{"error":"unknown_country"}`, domain.ErrUnknownCountry.Error()},
		{404, `{"error":"unknown_server"}`, domain.ErrUnknownServer.Error()},
		{404, `{"error":"not_found"}`, "The control API gave an unexpected answer (HTTP status 404)."},
		{409, `{"error":"no_alternative"}`, domain.ErrNoAlternative.Error()},
		{409, `{"error":"not_connected"}`, domain.ErrNotConnected.Error()},
		{409, `{"error":"operation_in_progress"}`, domain.ErrOperationRunning.Error()},
		{409, `{"error":"shutting_down"}`, domain.ErrShuttingDown.Error()},
		{409, `{"error":"something_new"}`, "The control API gave an unexpected answer (HTTP status 409)."},
		{502, `{"error":"invalid_profile"}`, domain.ErrServerUnusable.Error()},
		{502, `{"error":"connection_failed"}`, domain.ErrChangeFailed.Error()},
		{502, `<html>`, "The control API gave an unexpected answer (HTTP status 502)."},
		{504, `{"error":"connection_timeout"}`, domain.ErrChangeFailed.Error()},
		{500, `{"error":"internal_error"}`, "The control API gave an unexpected answer (HTTP status 500)."},
		{302, ``, "The control API gave an unexpected answer (HTTP status 302)."},
		{200, `<html>`, "The control API gave an unexpected answer (HTTP status 200)."},
		{200, `{}`, "The control API gave an unexpected answer (HTTP status 200)."},
	} {
		client, api := newClient(t)
		api.Set("/v1/connect", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/v1/status")
			testsupport.Answer(c.status, c.body)(w, r)
		})
		_, err := client.ConnectCountry(t.Context(), "de")
		if err == nil || domain.SafeText(err) != c.want {
			t.Errorf("%d %s:\ngot  %v\nwant %s", c.status, c.body, err, c.want)
		}
		if n := len(api.Requests()); n != 1 {
			t.Errorf("%d %s: %d requests", c.status, c.body, n)
		}
	}
}

func TestNoReply(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"slow": testsupport.Hang,
		"lost": testsupport.LoseReply,
		"cut": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(`{"status":`))
		},
	} {
		c, api := newClient(t)
		api.Set("/v1/reconnect", answer)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		_, err := c.ChangeServer(ctx)
		cancel()
		if !errors.Is(err, domain.ErrNoReply) {
			t.Errorf("%s: got %v", name, err)
		}
		if n := len(api.Changes()); n != 1 {
			t.Errorf("%s: sent %d times", name, n)
		}
	}
}

func TestUnreachable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	_, err = New("http://"+address, "secret-token").ChangeServer(t.Context())
	if !errors.Is(err, domain.ErrUnreachable) || errors.Is(err, domain.ErrNoReply) {
		t.Errorf("got %v", err)
	}
	if strings.Contains(domain.SafeText(err), address) || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("the error tells too much: %v", err)
	}
}
