// Package ports defines what the use cases need from the outside.
package ports

import (
	"context"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
)

// VPNController is the control API of the VPN.
//
// The countries in its connections have a code but no name. Its errors wrap the
// ones in domain. In particular, domain.ErrUnreachable promises that nothing was
// sent, and domain.ErrNoReply that the request was not sent a second time. A
// change goes on in the API after ctx ends.
type VPNController interface {
	Status(ctx context.Context) (domain.Connection, error)
	// Countries returns the selection. The names are empty.
	Countries(ctx context.Context) ([]domain.CountryServers, error)
	// Servers returns the names of the servers of a country, in any order.
	Servers(ctx context.Context, country string) ([]string, error)

	ConnectCountry(ctx context.Context, country string) (domain.Connection, error)
	ConnectServer(ctx context.Context, server string) (domain.Connection, error)
	ChangeCountry(ctx context.Context, filters domain.CountryFilters) (domain.Connection, error)
	ChangeServer(ctx context.Context) (domain.Connection, error)
	Disconnect(ctx context.Context) (domain.Connection, error)
}

// CountryNames knows countries by their two-letter codes, in any case.
type CountryNames interface {
	// Name returns the English name, or the code itself if it has none.
	Name(code string) string
	// Same reports whether two codes are the same country, like uk and gb.
	Same(a, b string) bool
}
