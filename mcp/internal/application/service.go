// Package application implements one use case per tool.
package application

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/ports"
)

const (
	defaultChangeWait = 45 * time.Second
	defaultReadWait   = 5 * time.Second
	maxListedServers  = 100
)

// Service implements the use cases.
type Service struct {
	vpn   ports.VPNController
	names ports.CountryNames

	// ChangeWait is how long a use case waits for a change before it reads the
	// status instead. ReadWait limits each read. Set them before the first use.
	ChangeWait time.Duration
	ReadWait   time.Duration
}

// NewService wires the use cases to their ports.
func NewService(vpn ports.VPNController, names ports.CountryNames) *Service {
	return &Service{vpn: vpn, names: names, ChangeWait: defaultChangeWait, ReadWait: defaultReadWait}
}

// Status returns the current connection.
func (s *Service) Status(ctx context.Context) (domain.Connection, error) {
	ctx, cancel := context.WithTimeout(ctx, s.ReadWait)
	defer cancel()
	conn, err := s.vpn.Status(ctx)
	if err != nil {
		return domain.Connection{}, err
	}
	return s.named(conn), nil
}

// ListCountries returns the selection with the names of the countries.
func (s *Service) ListCountries(ctx context.Context) ([]domain.CountryServers, error) {
	ctx, cancel := context.WithTimeout(ctx, s.ReadWait)
	defer cancel()
	countries, err := s.vpn.Countries(ctx)
	if err != nil {
		return nil, err
	}
	for i := range countries {
		countries[i].Name = s.names.Name(countries[i].Code)
	}
	return countries, nil
}

// ListServers returns the first servers of a country, in alphabetical order.
func (s *Service) ListServers(ctx context.Context, country string) (domain.ServerList, error) {
	found, err := s.resolve(ctx, country)
	if err != nil {
		return domain.ServerList{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.ReadWait)
	defer cancel()
	servers, err := s.vpn.Servers(ctx, found.Code)
	if err != nil {
		return domain.ServerList{}, err
	}
	servers = slices.Sorted(slices.Values(servers))
	return domain.ServerList{
		Country: found, Total: len(servers), Servers: servers[:min(len(servers), maxListedServers)],
	}, nil
}

// Connect connects to a country or to one exact server. A blank value counts as
// absent, because some models fill in every optional field.
func (s *Service) Connect(ctx context.Context, country, server string) (domain.Change, error) {
	country, server = strings.TrimSpace(country), strings.TrimSpace(server)
	if (country == "") == (server == "") {
		return domain.Change{}, domain.ErrExactlyOneRequired
	}
	if server != "" {
		return s.change(ctx, func(ctx context.Context) (domain.Connection, error) {
			return s.vpn.ConnectServer(ctx, server)
		})
	}
	found, err := s.resolve(ctx, country)
	if err != nil {
		return domain.Change{}, err
	}
	return s.change(ctx, func(ctx context.Context) (domain.Connection, error) {
		return s.vpn.ConnectCountry(ctx, found.Code)
	})
}

// ChangeCountry moves to another country, optionally one of countries and never
// one of exclude.
func (s *Service) ChangeCountry(ctx context.Context, countries, exclude []string) (domain.Change, error) {
	filters, err := s.resolveFilters(ctx, countries, exclude)
	if err != nil {
		return domain.Change{}, err
	}
	return s.change(ctx, func(ctx context.Context) (domain.Connection, error) {
		return s.vpn.ChangeCountry(ctx, filters)
	})
}

// ChangeServer moves to another server of the current country.
func (s *Service) ChangeServer(ctx context.Context) (domain.Change, error) {
	return s.change(ctx, s.vpn.ChangeServer)
}

// Disconnect stops the VPN connection.
func (s *Service) Disconnect(ctx context.Context) (domain.Change, error) {
	return s.change(ctx, s.vpn.Disconnect)
}

// named fills in the names of the countries of a connection.
func (s *Service) named(conn domain.Connection) domain.Connection {
	for _, c := range []*domain.Country{&conn.Country, &conn.PreviousCountry} {
		if c.Code != "" {
			c.Name = s.names.Name(c.Code)
		}
	}
	return conn
}
