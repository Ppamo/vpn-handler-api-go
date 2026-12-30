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

	restrictions domain.RotationFilters
	logLevel     slog.Level
}

// defaultConfig supplies every setting that the file omits.
func defaultConfig() config {
	return config{
		Listen:                   "127.0.0.1:8080",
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
	}
}

const maxTimeoutSeconds = 3600

var interfaceName = regexp.MustCompile(`^tun[0-9]{1,3}$`)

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
	if err != nil || !listen.Addr().IsLoopback() {
		return fmt.Errorf("listen must be a loopback IP address and port, got %q", c.Listen)
	}
	for _, p := range []struct{ name, value string }{
		{"openvpn_binary", c.OpenVPNBinary},
		{"servers_directory", c.ServersDirectory},
		{"credentials_file", c.CredentialsFile},
		{"token_file", c.TokenFile},
		{"runtime_directory", c.RuntimeDirectory},
	} {
		if !filepath.IsAbs(p.value) {
			return fmt.Errorf("%s must be an absolute path, got %q", p.name, p.value)
		}
	}
	if !interfaceName.MatchString(c.Interface) {
		return fmt.Errorf("interface must look like tun0, got %q", c.Interface)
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
