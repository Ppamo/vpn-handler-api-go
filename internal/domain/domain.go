// Package domain holds the core types shared by every layer.
package domain

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// Status is the lifecycle state of the managed tunnel.
type Status string

const (
	StatusDisconnected  Status = "disconnected"
	StatusConnecting    Status = "connecting"
	StatusRotating      Status = "rotating"
	StatusConnected     Status = "connected"
	StatusDisconnecting Status = "disconnecting"
	StatusFailed        Status = "failed"
)

// Server is one trusted inventory entry.
type Server struct {
	Country string
	Name    string
	// Profile is the local OpenVPN profile path, if any. It must never leave the process.
	Profile string
}

// Country summarizes the eligible servers that share a country code.
type Country struct {
	Code    string
	Servers int
}

// Connection is a snapshot of the managed tunnel. Zero fields are unavailable.
type Connection struct {
	Status          Status
	PreviousCountry string
	Country         string
	Server          string
	PublicIP        string
	Interface       string
	ConnectedAt     time.Time
	PID             int
}

// RotationFilters restricts countries. An empty Include list imposes no
// restriction, and Exclude always wins over Include.
type RotationFilters struct {
	Include []string
	Exclude []string
}

// Allows reports whether the normalized country code passes the filters.
func (f RotationFilters) Allows(country string) bool {
	if slices.Contains(f.Exclude, country) {
		return false
	}
	return len(f.Include) == 0 || slices.Contains(f.Include, country)
}

// NewRotationFilters normalizes and validates country lists.
func NewRotationFilters(include, exclude []string) (RotationFilters, error) {
	in, err := normalizeCountries(include)
	if err != nil {
		return RotationFilters{}, err
	}
	ex, err := normalizeCountries(exclude)
	if err != nil {
		return RotationFilters{}, err
	}
	return RotationFilters{Include: in, Exclude: ex}, nil
}

func normalizeCountries(codes []string) ([]string, error) {
	out := make([]string, 0, len(codes))
	for _, code := range codes {
		c, err := NormalizeCountry(code)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// NormalizeCountry lowercases a two-letter country code.
func NormalizeCountry(code string) (string, error) {
	c := strings.ToLower(code)
	if len(c) != 2 || c[0] < 'a' || c[0] > 'z' || c[1] < 'a' || c[1] > 'z' {
		return "", ErrInvalidCountry
	}
	return c, nil
}

// These errors are safe to show to API clients. Adapters wrap them with
// internal detail, which is only logged.
var (
	ErrInvalidCountry       = errors.New("Country codes must have exactly two letters.")
	ErrUnknownCountry       = errors.New("The country is unknown or not eligible.")
	ErrUnknownServer        = errors.New("The server is unknown or not eligible.")
	ErrNoAlternativeCountry = errors.New("No other eligible country is available.")
	ErrNoAlternativeServer  = errors.New("No other eligible server is available in the current country.")
	ErrNotConnected         = errors.New("This operation requires an active connection.")
	ErrBusy                 = errors.New("Another connection change is in progress.")
	ErrShuttingDown         = errors.New("The controller is shutting down.")
	ErrInvalidProfile       = errors.New("The selected server cannot be used; the current connection was not changed.")
	ErrConnectionFailed     = errors.New("The VPN tunnel or its verification failed.")
	ErrTimeout              = errors.New("The connection deadline expired.")
)
