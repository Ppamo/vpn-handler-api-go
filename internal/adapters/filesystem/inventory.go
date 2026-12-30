package filesystem

import (
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

// profileName matches NordVPN UDP profiles such as de1234.nordvpn.com.udp.ovpn,
// us-ca12.nordvpn.com.udp1194.ovpn or de1234.nordvpn.com.ovpn. TCP profiles do
// not match.
var profileName = regexp.MustCompile(`^(([a-z]{2})(?:-[a-z0-9]+)*[0-9]*\.nordvpn\.com)(?:\.udp(?:1194)?)?\.ovpn$`)

// Inventory is an immutable, in-memory index of the eligible profiles.
type Inventory struct {
	servers   []domain.Server
	byName    map[string]domain.Server
	byCountry map[string][]domain.Server
}

// LoadInventory indexes the profiles under root that pass the configured
// restrictions. Untrusted entries are skipped with a warning. It fails when
// root holds no usable profile at all.
func LoadInventory(root string, restrictions domain.RotationFilters, log *slog.Logger) (*Inventory, error) {
	inv := &Inventory{byName: map[string]domain.Server{}, byCountry: map[string][]domain.Server{}}
	usable := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		match := profileName.FindStringSubmatch(d.Name())
		if !d.IsDir() && match == nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			if err := CheckTrusted(info); err != nil {
				if path == root {
					return fmt.Errorf("%s: %w", path, err)
				}
				log.Warn("skipping untrusted profile directory", "path", path, "reason", err)
				return fs.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			log.Warn("skipping profile that is not a regular file", "path", path)
			return nil
		}
		if err := CheckTrusted(info); err != nil {
			log.Warn("skipping untrusted profile", "path", path, "reason", err)
			return nil
		}
		usable++
		server := domain.Server{Name: match[1], Country: match[2], Profile: path}
		if !restrictions.Allows(server.Country) {
			return nil
		}
		if first, dup := inv.byName[server.Name]; dup {
			log.Warn("skipping duplicate profile", "path", path, "using", first.Profile)
			return nil
		}
		inv.byName[server.Name] = server
		inv.servers = append(inv.servers, server)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read profile directory: %w", err)
	}
	if usable == 0 {
		return nil, fmt.Errorf("no usable NordVPN UDP profiles found in %s", root)
	}
	slices.SortFunc(inv.servers, func(a, b domain.Server) int { return strings.Compare(a.Name, b.Name) })
	for _, s := range inv.servers {
		inv.byCountry[s.Country] = append(inv.byCountry[s.Country], s)
	}
	return inv, nil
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

// FindServer implements ports.Inventory. Names are only looked up in the index
// and never turned into paths.
func (i *Inventory) FindServer(name string) (domain.Server, error) {
	server, ok := i.byName[name]
	if !ok {
		return domain.Server{}, domain.ErrUnknownServer
	}
	return server, nil
}
