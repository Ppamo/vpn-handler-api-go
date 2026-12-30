// Package wireguard controls one kernel WireGuard tunnel and verifies it.
package wireguard

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/filesystem"
	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

var serverName = regexp.MustCompile(`^([a-z]{2})(?:-[a-z0-9]+)*[0-9]*\.nordvpn\.com$`)

// Endpoint is where and how to reach one server.
type Endpoint struct {
	Address   netip.Addr
	PublicKey string
}

// Inventory is an immutable, in-memory index of the eligible servers.
type Inventory struct {
	servers   []domain.Server
	byName    map[string]domain.Server
	byCountry map[string][]domain.Server
	endpoints map[string]Endpoint
}

// LoadInventory reads a trusted list with one server per line: name, IPv4
// address and public key. Lines starting with # are comments. Any malformed line
// fails the whole list, because it should come from a tool.
func LoadInventory(path string, restrictions domain.RotationFilters, log *slog.Logger) (*Inventory, error) {
	data, err := filesystem.ReadTrusted(path)
	if err != nil {
		return nil, err
	}
	inv := &Inventory{
		byName:    map[string]domain.Server{},
		byCountry: map[string][]domain.Server{},
		endpoints: map[string]Endpoint{},
	}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for number := 1; scanner.Scan(); number++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		server, endpoint, err := parseServer(line)
		if err != nil {
			return nil, fmt.Errorf("%s: line %d: %w", path, number, err)
		}
		if seen[server.Name] {
			log.Warn("skipping duplicate server", "server", server.Name)
			continue
		}
		seen[server.Name] = true
		if restrictions.Allows(server.Country) {
			inv.servers = append(inv.servers, server)
			inv.byName[server.Name] = server
			inv.endpoints[server.Name] = endpoint
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("%s: no servers found", path)
	}
	slices.SortFunc(inv.servers, func(a, b domain.Server) int { return strings.Compare(a.Name, b.Name) })
	for _, s := range inv.servers {
		inv.byCountry[s.Country] = append(inv.byCountry[s.Country], s)
	}
	return inv, nil
}

func parseServer(line string) (domain.Server, Endpoint, error) {
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return domain.Server{}, Endpoint{}, fmt.Errorf("expected a name, an address and a public key")
	}
	match := serverName.FindStringSubmatch(fields[0])
	if match == nil {
		return domain.Server{}, Endpoint{}, fmt.Errorf("invalid server name %q", fields[0])
	}
	address, err := netip.ParseAddr(fields[1])
	if err != nil || !address.Is4() || !address.IsGlobalUnicast() {
		return domain.Server{}, Endpoint{}, fmt.Errorf("invalid IPv4 address %q", fields[1])
	}
	if key, err := base64.StdEncoding.DecodeString(fields[2]); err != nil || len(key) != 32 {
		return domain.Server{}, Endpoint{}, fmt.Errorf("invalid public key")
	}
	return domain.Server{Name: fields[0], Country: match[1]}, Endpoint{Address: address, PublicKey: fields[2]}, nil
}

// Countries implements ports.Inventory.
func (i *Inventory) Countries() ([]domain.Country, error) {
	out := make([]domain.Country, 0, len(i.byCountry))
	for code, servers := range i.byCountry {
		out = append(out, domain.Country{Code: code, Servers: len(servers)})
	}
	slices.SortFunc(out, func(a, b domain.Country) int { return strings.Compare(a.Code, b.Code) })
	return out, nil
}

// Servers implements ports.Inventory.
func (i *Inventory) Servers(country string) ([]domain.Server, error) {
	if country == "" {
		return slices.Clone(i.servers), nil
	}
	servers, ok := i.byCountry[country]
	if !ok {
		return nil, domain.ErrUnknownCountry
	}
	return slices.Clone(servers), nil
}

// FindServer implements ports.Inventory.
func (i *Inventory) FindServer(name string) (domain.Server, error) {
	server, ok := i.byName[name]
	if !ok {
		return domain.Server{}, domain.ErrUnknownServer
	}
	return server, nil
}

// Endpoint returns how to reach an eligible server.
func (i *Inventory) Endpoint(name string) (Endpoint, bool) {
	endpoint, ok := i.endpoints[name]
	return endpoint, ok
}
