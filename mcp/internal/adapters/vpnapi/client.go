// Package vpnapi is a client of the VPN's control API.
package vpnapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
)

const (
	dialTimeout  = 5 * time.Second
	maxBodyBytes = 8 << 20
)

// Client implements ports.VPNController. Its callers set the deadlines.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New returns a client of the API at base, such as http://nord-proxy:8080.
func New(base, token string) *Client {
	return &Client{
		base:  strings.TrimRight(base, "/"),
		token: token,
		http: &http.Client{
			Transport: &http.Transport{
				// The API is on the local network. HTTP_PROXY could even be the
				// proxy that this API controls.
				Proxy:       nil,
				DialContext: (&net.Dialer{Timeout: dialTimeout}).DialContext,
				// With a connection per request, a request that got no connection
				// was certainly not sent, and net/http never sends one again.
				DisableKeepAlives: true,
			},
			// Never take the token to another place.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Status implements ports.VPNController.
func (c *Client) Status(ctx context.Context) (domain.Connection, error) {
	return c.connection(ctx, http.MethodGet, "/v1/status", nil)
}

// Countries implements ports.VPNController.
func (c *Client) Countries(ctx context.Context) ([]domain.CountryServers, error) {
	var body struct {
		Countries *[]struct {
			Code    string `json:"code"`
			Servers int    `json:"servers"`
		} `json:"countries"`
	}
	if err := c.call(ctx, http.MethodGet, "/v1/countries", nil, &body); err != nil {
		return nil, err
	}
	if body.Countries == nil {
		return nil, domain.UnexpectedAnswer(http.StatusOK)
	}
	out := make([]domain.CountryServers, 0, len(*body.Countries))
	for _, country := range *body.Countries {
		out = append(out, domain.CountryServers{Country: domain.Country{Code: country.Code}, Servers: country.Servers})
	}
	return out, nil
}

// Servers implements ports.VPNController.
func (c *Client) Servers(ctx context.Context, country string) ([]string, error) {
	var body struct {
		Servers *[]struct {
			Server string `json:"server"`
		} `json:"servers"`
	}
	path := "/v1/servers?" + url.Values{"country": {country}}.Encode()
	if err := c.call(ctx, http.MethodGet, path, nil, &body); err != nil {
		return nil, err
	}
	if body.Servers == nil {
		return nil, domain.UnexpectedAnswer(http.StatusOK)
	}
	out := make([]string, 0, len(*body.Servers))
	for _, server := range *body.Servers {
		out = append(out, server.Server)
	}
	return out, nil
}

// ConnectCountry implements ports.VPNController.
func (c *Client) ConnectCountry(ctx context.Context, country string) (domain.Connection, error) {
	return c.connection(ctx, http.MethodPost, "/v1/connect", map[string]string{"country": country})
}

// ConnectServer implements ports.VPNController.
func (c *Client) ConnectServer(ctx context.Context, server string) (domain.Connection, error) {
	return c.connection(ctx, http.MethodPost, "/v1/connect", map[string]string{"server": server})
}

// ChangeCountry implements ports.VPNController.
func (c *Client) ChangeCountry(ctx context.Context, filters domain.CountryFilters) (domain.Connection, error) {
	return c.connection(ctx, http.MethodPost, "/v1/rotate", struct {
		Countries []string `json:"countries,omitempty"`
		Exclude   []string `json:"exclude,omitempty"`
	}{filters.Countries, filters.Exclude})
}

// ChangeServer implements ports.VPNController.
func (c *Client) ChangeServer(ctx context.Context) (domain.Connection, error) {
	return c.connection(ctx, http.MethodPost, "/v1/reconnect", struct{}{})
}

// Disconnect implements ports.VPNController.
func (c *Client) Disconnect(ctx context.Context) (domain.Connection, error) {
	return c.connection(ctx, http.MethodPost, "/v1/disconnect", struct{}{})
}

func (c *Client) connection(ctx context.Context, method, path string, input any) (domain.Connection, error) {
	var body struct {
		Status          domain.Status `json:"status"`
		PreviousCountry string        `json:"previous_country"`
		Country         string        `json:"country"`
		Server          string        `json:"server"`
		PublicIP        string        `json:"public_ip"`
		ConnectedAt     time.Time     `json:"connected_at"`
		UptimeSeconds   *int64        `json:"uptime_seconds"`
	}
	if err := c.call(ctx, method, path, input, &body); err != nil {
		return domain.Connection{}, err
	}
	if !body.Status.Known() {
		return domain.Connection{}, fmt.Errorf("unknown status %q: %w", body.Status, domain.UnexpectedAnswer(http.StatusOK))
	}
	return domain.Connection{
		Status:          body.Status,
		PreviousCountry: domain.Country{Code: body.PreviousCountry},
		Country:         domain.Country{Code: body.Country},
		Server:          body.Server,
		PublicIP:        body.PublicIP,
		ConnectedAt:     body.ConnectedAt,
		UptimeSeconds:   body.UptimeSeconds,
	}, nil
}

// call sends one request, once, and decodes its answer into output.
func (c *Client) call(ctx context.Context, method, path string, input, output any) error {
	var content io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		content = bytes.NewReader(data)
	}
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, content)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	response, err := c.http.Do(request)
	if err != nil {
		if !connected.Load() {
			return fmt.Errorf("%w: %w", domain.ErrUnreachable, err)
		}
		return fmt.Errorf("%w: %w", domain.ErrNoReply, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes))
	if err != nil {
		return fmt.Errorf("%w: %w", domain.ErrNoReply, err)
	}
	if response.StatusCode != http.StatusOK {
		return apiError(response.StatusCode, data)
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("%w: %w", domain.UnexpectedAnswer(response.StatusCode), err)
	}
	return nil
}

// answers maps the documented errors, by HTTP status and error code.
var answers = map[int]map[string]error{
	http.StatusNotFound: {
		"unknown_country": domain.ErrUnknownCountry,
		"unknown_server":  domain.ErrUnknownServer,
	},
	http.StatusConflict: {
		"no_alternative":        domain.ErrNoAlternative,
		"not_connected":         domain.ErrNotConnected,
		"operation_in_progress": domain.ErrOperationRunning,
		"shutting_down":         domain.ErrShuttingDown,
	},
	http.StatusBadGateway: {
		"invalid_profile":   domain.ErrServerUnusable,
		"connection_failed": domain.ErrChangeFailed,
	},
}

func apiError(status int, data []byte) error {
	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	// An answer without this form leaves both empty.
	_ = json.Unmarshal(data, &body)
	switch status {
	case http.StatusBadRequest:
		return domain.InvalidInput(body.Message)
	case http.StatusUnauthorized:
		return domain.ErrUnauthorized
	case http.StatusGatewayTimeout:
		return domain.ErrChangeFailed
	}
	if err, ok := answers[status][body.Error]; ok {
		return err
	}
	return domain.UnexpectedAnswer(status)
}
