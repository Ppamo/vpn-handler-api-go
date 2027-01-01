// Package mcp offers the use cases as MCP tools, over HTTP and stdio.
package mcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/application"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
)

const (
	instructions = "Controls the NordVPN connection of a proxy on the home network. " +
		"Only the countries and servers of its selection can be used."
	breaksConnections = " This breaks the connections that are open through the VPN."
)

type noInput struct{}

type listServersInput struct {
	Country string `json:"country" jsonschema:"Country code or English name, such as de or Germany"`
}

type connectInput struct {
	Country string `json:"country,omitempty" jsonschema:"Country code or English name, such as de or Germany. Leave it out when giving a server"`
	Server  string `json:"server,omitempty" jsonschema:"Exact server name from vpn_list_servers. Leave it out when giving a country"`
}

type changeCountryInput struct {
	Countries []string `json:"countries,omitempty" jsonschema:"Move to one of these countries only, by code or English name"`
	Exclude   []string `json:"exclude,omitempty" jsonschema:"Never move to these countries, by code or English name"`
}

type country struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

type countryServers struct {
	Code    string `json:"code"`
	Name    string `json:"name"`
	Servers int    `json:"servers" jsonschema:"Number of servers"`
}

type connection struct {
	Status          string   `json:"status" jsonschema:"disconnected, connecting, rotating, connected, disconnecting or failed"`
	PreviousCountry *country `json:"previous_country,omitempty"`
	Country         *country `json:"country,omitempty"`
	Server          string   `json:"server,omitempty"`
	PublicIP        string   `json:"public_ip,omitempty"`
	ConnectedAt     string   `json:"connected_at,omitempty"`
	UptimeSeconds   *int64   `json:"uptime_seconds,omitempty"`
}

type statusOutput struct {
	Connection connection `json:"connection"`
}

type countriesOutput struct {
	Countries []countryServers `json:"countries"`
}

type serversOutput struct {
	Country country  `json:"country"`
	Total   int      `json:"total" jsonschema:"Number of servers of the country, which can be more than the ones listed"`
	Servers []string `json:"servers" jsonschema:"Up to 100 server names in alphabetical order"`
}

type changeOutput struct {
	Outcome    string     `json:"outcome" jsonschema:"completed, in_progress or unknown"`
	Connection connection `json:"connection"`
}

// NewServer returns an MCP server with the seven tools.
func NewServer(service *application.Service, version string, log *slog.Logger) *sdk.Server {
	server := sdk.NewServer(&sdk.Implementation{Name: "vpn-mcp", Version: version}, &sdk.ServerOptions{
		Instructions: instructions,
		Logger:       forSDK(log),
		Capabilities: &sdk.ServerCapabilities{}, // the tools are added to it
	})
	readOnly := &sdk.ToolAnnotations{ReadOnlyHint: true}
	destructive := true
	changes := &sdk.ToolAnnotations{DestructiveHint: &destructive}

	add(server, log, "vpn_status", readOnly,
		"Shows the current state of the VPN connection: status, country, server and public IP.",
		func(ctx context.Context, _ noInput) (statusOutput, string, error) {
			conn, err := service.Status(ctx)
			return statusOutput{toConnection(conn)}, sentence(conn.String()), err
		})
	add(server, log, "vpn_list_countries", readOnly,
		"Lists the countries that the VPN can use, with the number of servers of each one.",
		func(ctx context.Context, _ noInput) (countriesOutput, string, error) {
			countries, err := service.ListCountries(ctx)
			return toCountries(countries), countriesText(countries), err
		})
	add(server, log, "vpn_list_servers", readOnly,
		"Lists the servers that the VPN can use in a country, up to 100.",
		func(ctx context.Context, in listServersInput) (serversOutput, string, error) {
			list, err := service.ListServers(ctx, in.Country)
			return serversOutput{country(list.Country), list.Total, nonNil(list.Servers)}, serversText(list), err
		})
	add(server, log, "vpn_connect", changes,
		"Connects the VPN to a country or to one exact server. Give exactly one of country and server."+breaksConnections,
		func(ctx context.Context, in connectInput) (changeOutput, string, error) {
			return changed(service.Connect(ctx, in.Country, in.Server))
		})
	add(server, log, "vpn_change_country", changes,
		"Moves the VPN to a different country, chosen at random, optionally limited by countries and exclude."+breaksConnections,
		func(ctx context.Context, in changeCountryInput) (changeOutput, string, error) {
			return changed(service.ChangeCountry(ctx, in.Countries, in.Exclude))
		})
	add(server, log, "vpn_change_server", changes,
		"Moves the VPN to another server of the current country, which changes the public IP."+breaksConnections,
		func(ctx context.Context, _ noInput) (changeOutput, string, error) {
			return changed(service.ChangeServer(ctx))
		})
	add(server, log, "vpn_disconnect", &sdk.ToolAnnotations{DestructiveHint: &destructive, IdempotentHint: true},
		"Disconnects the VPN."+breaksConnections+" The proxy stops carrying traffic until the next connection.",
		func(ctx context.Context, _ noInput) (changeOutput, string, error) {
			return changed(service.Disconnect(ctx))
		})
	return server
}

// add registers a tool whose result is structured data and a sentence. Only the
// safe text of an error reaches the client. The rest is logged.
func add[In, Out any](server *sdk.Server, log *slog.Logger, name string, hints *sdk.ToolAnnotations, description string,
	run func(context.Context, In) (Out, string, error)) {
	tool := &sdk.Tool{
		Name: name, Description: description, Annotations: hints,
		InputSchema: schemaFor[In](), OutputSchema: schemaFor[Out](),
	}
	sdk.AddTool(server, tool, func(ctx context.Context, _ *sdk.CallToolRequest, in In) (*sdk.CallToolResult, Out, error) {
		start := time.Now()
		out, text, err := run(ctx, in)
		duration := time.Since(start).Round(time.Millisecond)
		if err != nil {
			log.Warn("tool failed", "tool", name, "duration", duration, "error", err)
			var none Out
			return nil, none, errors.New(domain.SafeText(err))
		}
		log.Info("tool called", "tool", name, "duration", duration)
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}}, out, nil
	})
}

// schemaFor infers a schema and simplifies it for clients that only know part of
// JSON Schema: no "null" next to the real type, and properties always present.
// Unknown fields are rejected, which is how the package infers structs.
func schemaFor[T any]() *jsonschema.Schema {
	schema, err := jsonschema.ForType(reflect.TypeFor[T](), nil)
	if err != nil {
		panic(err) // the types are fixed, so this can only be a programming error
	}
	simplify(schema)
	return schema
}

func simplify(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	if types := slices.DeleteFunc(slices.Clone(s.Types), func(t string) bool { return t == "null" }); len(types) == 1 {
		s.Type, s.Types = types[0], nil
	}
	if s.Type == "object" && s.Properties == nil {
		s.Properties = map[string]*jsonschema.Schema{}
	}
	for _, property := range s.Properties {
		simplify(property)
	}
	simplify(s.Items)
}

func changed(change domain.Change, err error) (changeOutput, string, error) {
	if err != nil {
		return changeOutput{}, "", err
	}
	text := "The change is completed: "
	switch change.Outcome {
	case domain.OutcomeInProgress:
		text = "The change is still in progress, so check vpn_status later: "
	case domain.OutcomeUnknown:
		text = "The outcome of the change is unknown, and this is the current state: "
	}
	return changeOutput{string(change.Outcome), toConnection(change.Connection)}, text + change.Connection.String() + ".", nil
}

func toConnection(c domain.Connection) connection {
	out := connection{
		Status: string(c.Status), PreviousCountry: toCountry(c.PreviousCountry), Country: toCountry(c.Country),
		Server: c.Server, PublicIP: c.PublicIP, UptimeSeconds: c.UptimeSeconds,
	}
	if !c.ConnectedAt.IsZero() {
		out.ConnectedAt = c.ConnectedAt.UTC().Format(time.RFC3339)
	}
	return out
}

func toCountry(c domain.Country) *country {
	if c.Code == "" {
		return nil
	}
	out := country(c)
	return &out
}

func toCountries(countries []domain.CountryServers) countriesOutput {
	out := countriesOutput{Countries: make([]countryServers, 0, len(countries))}
	for _, c := range countries {
		out.Countries = append(out.Countries, countryServers{c.Code, c.Name, c.Servers})
	}
	return out
}

func countriesText(countries []domain.CountryServers) string {
	if len(countries) == 0 {
		return "There are no countries available."
	}
	names := make([]string, 0, len(countries))
	for _, c := range countries {
		names = append(names, fmt.Sprintf("%s with %s", c.Country, count(c.Servers, "server", "servers")))
	}
	return fmt.Sprintf("The VPN can use %s: %s.", count(len(countries), "country", "countries"), strings.Join(names, ", "))
}

func serversText(list domain.ServerList) string {
	if len(list.Servers) == 0 {
		return fmt.Sprintf("%s has no servers.", list.Country)
	}
	which := ""
	if len(list.Servers) < list.Total {
		which = fmt.Sprintf(", of which these are the first %d", len(list.Servers))
	}
	return fmt.Sprintf("%s has %s%s: %s.", list.Country, count(list.Total, "server", "servers"), which,
		strings.Join(list.Servers, ", "))
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func sentence(clause string) string { return strings.ToUpper(clause[:1]) + clause[1:] + "." }

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}
