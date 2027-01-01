// Package testsupport provides fakes for tests.
package testsupport

import (
	"context"
	"fmt"
	"sync"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
)

// Controller is an in-memory ports.VPNController.
type Controller struct {
	Selection []domain.CountryServers
	// ServerNames is what Servers returns.
	ServerNames []string
	// Current is what Status returns.
	Current domain.Connection
	// Err fails every request, StatusErr only Status, and ChangeErr only changes.
	Err, StatusErr, ChangeErr error
	// Hang makes changes, or Status, last until the context ends.
	HangChanges, HangStatus bool
	// Entered, when set, receives a value when a change starts.
	Entered chan struct{}

	mu      sync.Mutex
	changes []string
}

// Changes lists the changes received, such as "connect de".
func (c *Controller) Changes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.changes...)
}

// Status implements ports.VPNController.
func (c *Controller) Status(ctx context.Context) (domain.Connection, error) {
	if c.HangStatus {
		<-ctx.Done()
		return domain.Connection{}, domain.ErrNoReply
	}
	if c.StatusErr != nil {
		return domain.Connection{}, c.StatusErr
	}
	return c.Current, c.Err
}

// Countries implements ports.VPNController.
func (c *Controller) Countries(context.Context) ([]domain.CountryServers, error) {
	return append([]domain.CountryServers(nil), c.Selection...), c.Err
}

// Servers implements ports.VPNController.
func (c *Controller) Servers(context.Context, string) ([]string, error) {
	return c.ServerNames, c.Err
}

// ConnectCountry implements ports.VPNController.
func (c *Controller) ConnectCountry(ctx context.Context, country string) (domain.Connection, error) {
	return c.change(ctx, "connect "+country, domain.Connection{
		Status: domain.StatusConnected, Country: domain.Country{Code: country}})
}

// ConnectServer implements ports.VPNController.
func (c *Controller) ConnectServer(ctx context.Context, server string) (domain.Connection, error) {
	return c.change(ctx, "connect "+server, domain.Connection{Status: domain.StatusConnected, Server: server})
}

// ChangeCountry implements ports.VPNController.
func (c *Controller) ChangeCountry(ctx context.Context, f domain.CountryFilters) (domain.Connection, error) {
	return c.change(ctx, fmt.Sprintf("rotate %v %v", f.Countries, f.Exclude), domain.Connection{
		Status: domain.StatusConnected, Country: domain.Country{Code: "nl"}, PreviousCountry: domain.Country{Code: "de"}})
}

// ChangeServer implements ports.VPNController.
func (c *Controller) ChangeServer(ctx context.Context) (domain.Connection, error) {
	return c.change(ctx, "reconnect", domain.Connection{Status: domain.StatusConnected})
}

// Disconnect implements ports.VPNController.
func (c *Controller) Disconnect(ctx context.Context) (domain.Connection, error) {
	return c.change(ctx, "disconnect", domain.Connection{Status: domain.StatusDisconnected})
}

func (c *Controller) change(ctx context.Context, what string, result domain.Connection) (domain.Connection, error) {
	c.mu.Lock()
	c.changes = append(c.changes, what)
	c.mu.Unlock()
	if c.Entered != nil {
		c.Entered <- struct{}{}
	}
	if c.HangChanges {
		<-ctx.Done()
		return domain.Connection{}, domain.ErrNoReply
	}
	if c.Err != nil || c.ChangeErr != nil {
		if c.ChangeErr != nil {
			return domain.Connection{}, c.ChangeErr
		}
		return domain.Connection{}, c.Err
	}
	return result, nil
}

// Countries returns a selection with one server per code.
func Countries(codes ...string) []domain.CountryServers {
	var out []domain.CountryServers
	for _, code := range codes {
		out = append(out, domain.CountryServers{Country: domain.Country{Code: code}, Servers: 1})
	}
	return out
}

// CountryNames is a ports.CountryNames with a few countries.
type CountryNames struct{}

// Name implements ports.CountryNames.
func (CountryNames) Name(code string) string {
	names := map[string]string{"de": "Germany", "nl": "Netherlands", "uk": "United Kingdom", "gb": "United Kingdom"}
	if name, ok := names[code]; ok {
		return name
	}
	return code
}

// Same implements ports.CountryNames.
func (CountryNames) Same(a, b string) bool {
	return a == b || (a == "uk" || a == "gb") && (b == "uk" || b == "gb")
}
