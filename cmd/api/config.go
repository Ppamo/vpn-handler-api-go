package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"

	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/filesystem"
	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

type config struct {
	Listen                   string   `json:"listen"`
	AllowNonLoopback         bool     `json:"allow_non_loopback"`
	VPNType                  string   `json:"vpn_type"`
	OpenVPNBinary            string   `json:"openvpn_binary"`
	ServersDirectory         string   `json:"servers_directory"`
	CredentialsFile          string   `json:"credentials_file"`
	TokenFile                string   `json:"token_file"`
	RuntimeDirectory         string   `json:"runtime_directory"`
	Interface                string   `json:"interface"`
	ConnectionTimeoutSeconds int      `json:"connection_timeout_seconds"`
	ShutdownTimeoutSeconds   int      `json:"shutdown_timeout_seconds"`
	AllowedCountries         []string `json:"allowed_countries"`
	ExcludedCountries        []string `json:"excluded_countries"`
	VerifyPublicIP           bool     `json:"verify_public_ip"`
	PublicIPEndpoint         string   `json:"public_ip_endpoint"`
	LogLevel                 string   `json:"log_level"`
	AutoConnectCountry       string   `json:"auto_connect_country"`

	WireGuardServersFile    string   `json:"wireguard_servers_file"`
	WireGuardPrivateKeyFile string   `json:"wireguard_private_key_file"`
	WireGuardAddress        string   `json:"wireguard_address"`
	WireGuardDNS            string   `json:"wireguard_dns"`
	TunnelDownCommand       []string `json:"tunnel_down_command"`

	restrictions domain.RotationFilters
	logLevel     slog.Level
	dns          netip.Addr
}

const (
	vpnOpenVPN   = "openvpn"
	vpnWireGuard = "wireguard"
)

// defaultConfig supplies every setting that the file omits.
func defaultConfig() config {
	return config{
		Listen:                   "127.0.0.1:8080",
		VPNType:                  vpnOpenVPN,
		OpenVPNBinary:            "/usr/sbin/openvpn",
		ServersDirectory:         "/etc/nordvpn/servers",
		CredentialsFile:          "/etc/nordvpn/credentials",
		TokenFile:                "/etc/nordvpn/api.token",
		RuntimeDirectory:         "/run/nordvpn-api",
		Interface:                "tun0",
		ConnectionTimeoutSeconds: 60,
		ShutdownTimeoutSeconds:   10,
		VerifyPublicIP:           true,
		PublicIPEndpoint:         "https://api.ipify.org",
		LogLevel:                 "info",
		WireGuardServersFile:     "/etc/nordvpn/wireguard-servers.txt",
		WireGuardPrivateKeyFile:  "/etc/nordvpn/wireguard.key",
		WireGuardAddress:         "10.5.0.2/32",
		WireGuardDNS:             "103.86.96.100",
	}
}

const maxTimeoutSeconds = 3600

// interfaceNames has the accepted interface names of each VPN type.
var interfaceNames = map[string]*regexp.Regexp{
	vpnOpenVPN:   regexp.MustCompile(`^tun[0-9]{1,3}$`),
	vpnWireGuard: regexp.MustCompile(`^wg[0-9]{1,3}$`),
}

func loadConfig(path string) (config, error) {
	data, err := filesystem.ReadTrusted(path)
	if err != nil {
		return config{}, err
	}
	cfg := defaultConfig()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return config{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return config{}, fmt.Errorf("%s: unexpected data after the JSON object", path)
	}
	if err := cfg.validate(); err != nil {
		return config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func (c *config) validate() error {
	listen, err := netip.ParseAddrPort(c.Listen)
	if err != nil || !listen.Addr().IsLoopback() && !c.AllowNonLoopback {
		return fmt.Errorf("listen must be a loopback IP address and port, got %q", c.Listen)
	}
	names, ok := interfaceNames[c.VPNType]
	if !ok {
		return fmt.Errorf("vpn_type must be %s or %s, got %q", vpnOpenVPN, vpnWireGuard, c.VPNType)
	}
	if !names.MatchString(c.Interface) {
		return fmt.Errorf("interface %q does not fit vpn_type %s: use a name like tun0 or wg0", c.Interface, c.VPNType)
	}
	type setting struct{ name, value string }
	paths := []setting{{"token_file", c.TokenFile}}
	if c.VPNType == vpnWireGuard {
		paths = append(paths, setting{"wireguard_servers_file", c.WireGuardServersFile},
			setting{"wireguard_private_key_file", c.WireGuardPrivateKeyFile})
		if len(c.TunnelDownCommand) > 0 {
			paths = append(paths, setting{"tunnel_down_command", c.TunnelDownCommand[0]})
		}
		if address, err := netip.ParsePrefix(c.WireGuardAddress); err != nil || !address.Addr().Is4() {
			return fmt.Errorf("wireguard_address must be an IPv4 address in CIDR notation, got %q", c.WireGuardAddress)
		}
		if c.dns, err = netip.ParseAddr(c.WireGuardDNS); err != nil || !c.dns.Is4() {
			return fmt.Errorf("wireguard_dns must be an IPv4 address, got %q", c.WireGuardDNS)
		}
	} else {
		paths = append(paths, setting{"openvpn_binary", c.OpenVPNBinary}, setting{"servers_directory", c.ServersDirectory},
			setting{"credentials_file", c.CredentialsFile}, setting{"runtime_directory", c.RuntimeDirectory})
		if len(c.TunnelDownCommand) > 0 {
			return fmt.Errorf("tunnel_down_command requires vpn_type %s", vpnWireGuard)
		}
	}
	for _, p := range paths {
		if !filepath.IsAbs(p.value) {
			return fmt.Errorf("%s must be an absolute path, got %q", p.name, p.value)
		}
	}
	if c.AutoConnectCountry != "" {
		if c.AutoConnectCountry, err = domain.NormalizeCountry(c.AutoConnectCountry); err != nil {
			return fmt.Errorf("auto_connect_country: %w", err)
		}
	}
	for _, t := range []struct {
		name  string
		value int
	}{
		{"connection_timeout_seconds", c.ConnectionTimeoutSeconds},
		{"shutdown_timeout_seconds", c.ShutdownTimeoutSeconds},
	} {
		if t.value < 1 || t.value > maxTimeoutSeconds {
			return fmt.Errorf("%s must be between 1 and %d, got %d", t.name, maxTimeoutSeconds, t.value)
		}
	}
	if c.restrictions, err = domain.NewRotationFilters(c.AllowedCountries, c.ExcludedCountries); err != nil {
		return fmt.Errorf("allowed_countries or excluded_countries: %w", err)
	}
	if c.VerifyPublicIP {
		u, err := url.Parse(c.PublicIPEndpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("public_ip_endpoint must be an https URL, got %q", c.PublicIPEndpoint)
		}
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
		return c.logLevel.UnmarshalText([]byte(c.LogLevel))
	}
	return fmt.Errorf("log_level must be debug, info, warn or error, got %q", c.LogLevel)
}
