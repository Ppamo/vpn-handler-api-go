// Package domain holds the core types shared by every layer.
package domain

import (
	"fmt"
	"strings"
	"time"
)

// Status is the state of the VPN, as the control API reports it.
type Status string

const (
	StatusDisconnected  Status = "disconnected"
	StatusConnecting    Status = "connecting"
	StatusRotating      Status = "rotating"
	StatusConnected     Status = "connected"
	StatusDisconnecting Status = "disconnecting"
	StatusFailed        Status = "failed"
)

// Known reports whether s is one of the states above.
func (s Status) Known() bool {
	switch s {
	case StatusDisconnected, StatusConnecting, StatusRotating, StatusConnected, StatusDisconnecting, StatusFailed:
		return true
	}
	return false
}

// Changing reports whether a change is under way.
func (s Status) Changing() bool {
	return s == StatusConnecting || s == StatusRotating || s == StatusDisconnecting
}

// Country is a country code of the control API with its English name.
type Country struct {
	Code string
	Name string
}

func (c Country) String() string { return fmt.Sprintf("%s (%s)", c.Name, c.Code) }

// CountryServers is a country of the selection and its number of servers.
type CountryServers struct {
	Country
	Servers int
}

// ServerList holds the first servers of a country. Total counts all of them.
type ServerList struct {
	Country Country
	Total   int
	Servers []string
}

// Connection is a snapshot of the VPN. Zero fields are unavailable.
type Connection struct {
	Status          Status
	PreviousCountry Country
	Country         Country
	Server          string
	PublicIP        string
	ConnectedAt     time.Time
	UptimeSeconds   *int64
}

// String describes the connection as a clause, such as "the VPN is disconnected".
func (c Connection) String() string {
	var b strings.Builder
	switch c.Status {
	case StatusRotating:
		b.WriteString("the VPN is changing country (rotating)")
	case StatusFailed:
		b.WriteString("the VPN connection has failed")
	default:
		b.WriteString("the VPN is " + string(c.Status))
	}
	if c.Country.Code != "" {
		if c.Status == StatusConnected || c.Status == StatusConnecting {
			b.WriteString(" to " + c.Country.String())
		} else {
			b.WriteString(", country " + c.Country.String())
		}
	}
	if c.Server != "" {
		b.WriteString(", server " + c.Server)
	}
	if c.PublicIP != "" {
		b.WriteString(", public IP " + c.PublicIP)
	}
	if !c.ConnectedAt.IsZero() {
		b.WriteString(", connected at " + c.ConnectedAt.UTC().Format(time.RFC3339))
	}
	if c.UptimeSeconds != nil {
		fmt.Fprintf(&b, ", uptime %d seconds", *c.UptimeSeconds)
	}
	if c.PreviousCountry.Code != "" {
		b.WriteString(", previous country " + c.PreviousCountry.String())
	}
	return b.String()
}

// CountryFilters restricts a change of country, by country code. An empty
// Countries list allows every country, and Exclude wins over it.
type CountryFilters struct {
	Countries []string
	Exclude   []string
}

// Outcome tells what is known about a change that did not fail.
type Outcome string

const (
	OutcomeCompleted  Outcome = "completed"
	OutcomeInProgress Outcome = "in_progress"
	OutcomeUnknown    Outcome = "unknown"
)

// Change is the result of a change of the connection.
type Change struct {
	Outcome    Outcome
	Connection Connection
}
