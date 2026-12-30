// Package ports declares what the application needs from the outside world.
package ports

import (
	"context"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

// VPN controls the single managed tunnel.
type VPN interface {
	// Validate checks that server can be launched, without side effects.
	Validate(ctx context.Context, server domain.Server) error
	// Connect replaces any managed tunnel and returns once the new one is
	// verified. ctx bounds the attempt, not the resulting tunnel.
	Connect(ctx context.Context, server domain.Server) error
	// Disconnect stops the managed tunnel. It succeeds when there is none.
	Disconnect(ctx context.Context) error
	// Status never blocks on a transition.
	Status(ctx context.Context) (domain.Connection, error)
}

// Inventory exposes eligible servers only.
type Inventory interface {
	Countries() ([]domain.Country, error)
	// Servers lists the servers of a country, or all when country is empty.
	Servers(country string) ([]domain.Server, error)
	// FindServer matches a server name exactly.
	FindServer(name string) (domain.Server, error)
}

// RotationPolicy picks a server. While current is connected, its country is
// not eligible.
type RotationPolicy interface {
	Select(current domain.Connection, available []domain.Server, filters domain.RotationFilters) (domain.Server, error)
}
