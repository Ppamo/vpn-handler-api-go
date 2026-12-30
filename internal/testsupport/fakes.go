// Package testsupport provides fake ports for tests.
package testsupport

import (
	"context"
	"sync"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

// VPN is an in-memory ports.VPN.
type VPN struct {
	mu   sync.Mutex
	conn domain.Connection

	Connects    []string
	Disconnects int
	ValidateErr error
	ConnectErr  error
	// Entered and Release, when set, hold Connect in the connecting state.
	Entered chan struct{}
	Release chan struct{}
}

func (v *VPN) set(c domain.Connection) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.conn = c
}

// Fail simulates a tunnel that dies by itself.
func (v *VPN) Fail() { v.set(domain.Connection{Status: domain.StatusFailed}) }

// Validate implements ports.VPN.
func (v *VPN) Validate(context.Context, domain.Server) error { return v.ValidateErr }

// Connect implements ports.VPN.
func (v *VPN) Connect(ctx context.Context, s domain.Server) error {
	v.Connects = append(v.Connects, s.Name)
	v.set(domain.Connection{Status: domain.StatusConnecting, Country: s.Country, Server: s.Name})
	if v.Entered != nil {
		v.Entered <- struct{}{}
		select {
		case <-v.Release:
		case <-ctx.Done():
			v.set(domain.Connection{Status: domain.StatusFailed})
			return domain.ErrConnectionFailed
		}
	}
	if v.ConnectErr != nil {
		v.set(domain.Connection{Status: domain.StatusFailed})
		return v.ConnectErr
	}
	v.set(domain.Connection{
		Status: domain.StatusConnected, Country: s.Country, Server: s.Name,
		PublicIP: "192.0.2.20", Interface: "tun0", ConnectedAt: time.Now(), PID: 1342,
	})
	return nil
}

// Disconnect implements ports.VPN.
func (v *VPN) Disconnect(context.Context) error {
	v.Disconnects++
	v.set(domain.Connection{Status: domain.StatusDisconnected})
	return nil
}

// Status implements ports.VPN.
func (v *VPN) Status(context.Context) (domain.Connection, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.conn.Status == "" {
		return domain.Connection{Status: domain.StatusDisconnected}, nil
	}
	return v.conn, nil
}

// Inventory is a ports.Inventory over a fixed list grouped by country.
type Inventory []domain.Server

// Servers implements ports.Inventory.
func (i Inventory) Servers(country string) ([]domain.Server, error) {
	var out []domain.Server
	for _, s := range i {
		if country == "" || s.Country == country {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, domain.ErrUnknownCountry
	}
	return out, nil
}

// Countries implements ports.Inventory.
func (i Inventory) Countries() ([]domain.Country, error) {
	var out []domain.Country
	for _, s := range i {
		if n := len(out); n > 0 && out[n-1].Code == s.Country {
			out[n-1].Servers++
		} else {
			out = append(out, domain.Country{Code: s.Country, Servers: 1})
		}
	}
	return out, nil
}

// FindServer implements ports.Inventory.
func (i Inventory) FindServer(name string) (domain.Server, error) {
	for _, s := range i {
		if s.Name == name {
			return s, nil
		}
	}
	return domain.Server{}, domain.ErrUnknownServer
}

// Servers is the inventory shared by the tests.
var Servers = Inventory{
	{Country: "de", Name: "de1.nordvpn.com"},
	{Country: "de", Name: "de2.nordvpn.com"},
	{Country: "jp", Name: "jp1.nordvpn.com"},
	{Country: "nl", Name: "nl1.nordvpn.com"},
}
