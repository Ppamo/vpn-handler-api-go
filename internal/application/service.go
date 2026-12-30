// Package application implements the use cases of the controller.
package application

import (
	"context"
	"sync"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
	"github.com/Ppamo/vpn-handler-api-go/internal/ports"
)

// Service serializes tunnel mutations and keeps status readable meanwhile.
//
// Mutations deliberately take no caller context: replacing the tunnel can break
// the caller's own network session, and that must not abort the change halfway.
// They are bounded by the VPN adapter's deadlines and by Shutdown.
type Service struct {
	vpn       ports.VPN
	inventory ports.Inventory
	policy    ports.RotationPolicy

	base     context.Context
	cancel   context.CancelFunc
	mutation sync.Mutex

	mu       sync.Mutex
	rotation rotation
}

// rotation remembers where the last rotation came from. It only applies while
// the server it led to is the connected one.
type rotation struct{ fromCountry, toServer string }

// NewService wires the use cases to their ports.
func NewService(vpn ports.VPN, inventory ports.Inventory, policy ports.RotationPolicy) *Service {
	base, cancel := context.WithCancel(context.Background())
	return &Service{vpn: vpn, inventory: inventory, policy: policy, base: base, cancel: cancel}
}

// begin claims the mutation slot or fails immediately.
func (s *Service) begin() error {
	if s.base.Err() != nil {
		return domain.ErrShuttingDown
	}
	if !s.mutation.TryLock() {
		return domain.ErrBusy
	}
	return nil
}

// Status returns the current connection state.
func (s *Service) Status(ctx context.Context) (domain.Connection, error) {
	conn, err := s.vpn.Status(ctx)
	if err != nil {
		return domain.Connection{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if conn.Status == domain.StatusConnected && conn.Server == s.rotation.toServer {
		conn.PreviousCountry = s.rotation.fromCountry
	}
	return conn, nil
}

// Countries lists eligible countries.
func (s *Service) Countries() ([]domain.Country, error) { return s.inventory.Countries() }

// Servers lists eligible servers, optionally for one country.
func (s *Service) Servers(country string) ([]domain.Server, error) {
	return s.inventory.Servers(country)
}

// ConnectCountry connects to any eligible server of a country.
func (s *Service) ConnectCountry(country string) (domain.Connection, error) {
	if err := s.begin(); err != nil {
		return domain.Connection{}, err
	}
	defer s.mutation.Unlock()

	servers, err := s.inventory.Servers(country)
	if err != nil {
		return domain.Connection{}, err
	}
	server, err := s.policy.Select(domain.Connection{}, servers, domain.RotationFilters{})
	if err != nil {
		return domain.Connection{}, err
	}
	return s.replace(server, "")
}

// ConnectServer connects to one exact inventory entry.
func (s *Service) ConnectServer(name string) (domain.Connection, error) {
	if err := s.begin(); err != nil {
		return domain.Connection{}, err
	}
	defer s.mutation.Unlock()

	server, err := s.inventory.FindServer(name)
	if err != nil {
		return domain.Connection{}, err
	}
	return s.replace(server, "")
}

// Rotate moves to a different country, or to any when disconnected.
func (s *Service) Rotate(filters domain.RotationFilters) (domain.Connection, error) {
	if err := s.begin(); err != nil {
		return domain.Connection{}, err
	}
	defer s.mutation.Unlock()

	current, err := s.vpn.Status(s.base)
	if err != nil {
		return domain.Connection{}, err
	}
	servers, err := s.inventory.Servers("")
	if err != nil {
		return domain.Connection{}, err
	}
	server, err := s.policy.Select(current, servers, filters)
	if err != nil {
		return domain.Connection{}, err
	}
	previous := ""
	if current.Status == domain.StatusConnected {
		previous = current.Country
	}
	return s.replace(server, previous)
}

// Reconnect moves to another server in the current country.
func (s *Service) Reconnect() (domain.Connection, error) {
	if err := s.begin(); err != nil {
		return domain.Connection{}, err
	}
	defer s.mutation.Unlock()

	current, err := s.vpn.Status(s.base)
	if err != nil {
		return domain.Connection{}, err
	}
	if current.Status != domain.StatusConnected {
		return domain.Connection{}, domain.ErrNotConnected
	}
	servers, err := s.inventory.Servers(current.Country)
	if err != nil {
		return domain.Connection{}, err
	}
	others := make([]domain.Server, 0, len(servers))
	for _, candidate := range servers {
		if candidate.Name != current.Server {
			others = append(others, candidate)
		}
	}
	if len(others) == 0 {
		return domain.Connection{}, domain.ErrNoAlternativeServer
	}
	server, err := s.policy.Select(domain.Connection{}, others, domain.RotationFilters{})
	if err != nil {
		return domain.Connection{}, err
	}
	return s.replace(server, "")
}

// Disconnect stops the managed tunnel.
func (s *Service) Disconnect() error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.mutation.Unlock()
	return s.vpn.Disconnect(s.base)
}

// Shutdown rejects new mutations, aborts the one in flight, waits for its
// cleanup and stops the tunnel. The service cannot be used for mutations again.
func (s *Service) Shutdown() error {
	s.cancel()
	s.mutation.Lock()
	defer s.mutation.Unlock()
	return s.vpn.Disconnect(context.Background())
}

// replace must be called with the mutation slot held. Nothing before
// vpn.Connect may disturb the current tunnel.
func (s *Service) replace(server domain.Server, previousCountry string) (domain.Connection, error) {
	if err := s.vpn.Validate(s.base, server); err != nil {
		return domain.Connection{}, err
	}
	s.mu.Lock()
	s.rotation = rotation{fromCountry: previousCountry, toServer: server.Name}
	s.mu.Unlock()

	if err := s.vpn.Connect(s.base, server); err != nil {
		return domain.Connection{}, err
	}
	conn, err := s.Status(s.base)
	if err != nil {
		return domain.Connection{}, err
	}
	if conn.Status != domain.StatusConnected {
		// The child died right after verification.
		return domain.Connection{}, domain.ErrConnectionFailed
	}
	return conn, nil
}
