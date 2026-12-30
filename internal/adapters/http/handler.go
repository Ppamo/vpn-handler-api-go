// Package http exposes the use cases as an authenticated JSON API.
package http

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/application"
	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

const maxBodyBytes = 64 << 10

type handler struct {
	service   *application.Service
	tokenHash [sha256.Size]byte
	log       *slog.Logger
	routes    map[string]route
}

type route struct {
	method string
	serve  func(*http.Request) (any, error)
}

// NewHandler returns the API. Every path requires the bearer token.
func NewHandler(service *application.Service, token string, log *slog.Logger) http.Handler {
	h := &handler{service: service, tokenHash: sha256.Sum256([]byte(token)), log: log}
	h.routes = map[string]route{
		"/health":        {http.MethodGet, h.health},
		"/v1/status":     {http.MethodGet, h.status},
		"/v1/countries":  {http.MethodGet, h.countries},
		"/v1/servers":    {http.MethodGet, h.servers},
		"/v1/connect":    {http.MethodPost, h.connect},
		"/v1/rotate":     {http.MethodPost, h.rotate},
		"/v1/reconnect":  {http.MethodPost, h.reconnect},
		"/v1/disconnect": {http.MethodPost, h.disconnect},
	}
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	status, body := h.dispatch(w, r)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.log.Debug("could not write response", "error", err)
	}
	// Log the path only: headers and query strings could carry secrets.
	h.log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", status,
		"duration", time.Since(start).Round(time.Millisecond))
}

func (h *handler) dispatch(w http.ResponseWriter, r *http.Request) (int, any) {
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		return http.StatusUnauthorized, errorResponse{"unauthorized", "A valid bearer token is required."}
	}
	rt, ok := h.routes[r.URL.Path]
	if !ok {
		return http.StatusNotFound, errorResponse{"not_found", "The requested path does not exist."}
	}
	if r.Method != rt.method {
		w.Header().Set("Allow", rt.method)
		return http.StatusMethodNotAllowed, errorResponse{"method_not_allowed", "Use " + rt.method + " for this path."}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := rt.serve(r)
	if err != nil {
		status, response := mapError(err)
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		}
		h.log.Log(r.Context(), level, "request failed", "path", r.URL.Path, "status", status, "error", err)
		return status, response
	}
	return http.StatusOK, body
}

func (h *handler) authorized(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	// Hashing first makes the comparison independent of the token length.
	got := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], h.tokenHash[:]) == 1
}

func (h *handler) health(*http.Request) (any, error) {
	return map[string]string{"status": "ok"}, nil
}

func (h *handler) status(r *http.Request) (any, error) {
	conn, err := h.service.Status(r.Context())
	return toConnection(conn), err
}

func (h *handler) countries(*http.Request) (any, error) {
	countries, err := h.service.Countries()
	if err != nil {
		return nil, err
	}
	out := countriesResponse{Countries: make([]countryResponse, 0, len(countries))}
	for _, c := range countries {
		out.Countries = append(out.Countries, countryResponse{c.Code, c.Servers})
	}
	return out, nil
}

func (h *handler) servers(r *http.Request) (any, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, badRequest("The query string is malformed.")
	}
	country := ""
	for key, values := range query {
		if key != "country" || len(values) != 1 {
			return nil, badRequest("Only a single country query parameter is accepted.")
		}
		if country, err = domain.NormalizeCountry(values[0]); err != nil {
			return nil, err
		}
	}
	servers, err := h.service.Servers(country)
	if err != nil {
		return nil, err
	}
	out := serversResponse{Servers: make([]serverResponse, 0, len(servers))}
	for _, s := range servers {
		out.Servers = append(out.Servers, serverResponse{s.Country, s.Name})
	}
	return out, nil
}

func (h *handler) connect(r *http.Request) (any, error) {
	var body struct {
		Country *string `json:"country"`
		Server  *string `json:"server"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if (body.Country == nil) == (body.Server == nil) {
		return nil, badRequest("Provide exactly one of country or server.")
	}
	if body.Server != nil {
		if *body.Server == "" {
			return nil, badRequest("The server must not be empty.")
		}
		return connectionResult(h.service.ConnectServer(*body.Server))
	}
	country, err := domain.NormalizeCountry(*body.Country)
	if err != nil {
		return nil, err
	}
	return connectionResult(h.service.ConnectCountry(country))
}

func (h *handler) rotate(r *http.Request) (any, error) {
	var body struct {
		Countries []string `json:"countries"`
		Exclude   []string `json:"exclude"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	filters, err := domain.NewRotationFilters(body.Countries, body.Exclude)
	if err != nil {
		return nil, err
	}
	return connectionResult(h.service.Rotate(filters))
}

func (h *handler) reconnect(r *http.Request) (any, error) {
	if err := decode(r, &struct{}{}); err != nil {
		return nil, err
	}
	return connectionResult(h.service.Reconnect())
}

func (h *handler) disconnect(r *http.Request) (any, error) {
	if err := decode(r, &struct{}{}); err != nil {
		return nil, err
	}
	if err := h.service.Disconnect(); err != nil {
		return nil, err
	}
	return toConnection(domain.Connection{Status: domain.StatusDisconnected}), nil
}

// decode reads an optional JSON object and rejects anything else.
func decode(r *http.Request, target any) error {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return badRequest("The request body could not be read or is too large.")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil
	}
	if data[0] != '{' {
		return badRequest("The request body must be a JSON object.")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return badRequest("The request body is malformed or has unknown fields.")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return badRequest("The request body must contain a single JSON object.")
	}
	return nil
}

type badRequest string

func (e badRequest) Error() string { return string(e) }

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

var errorMappings = []struct {
	err    error
	status int
	code   string
}{
	{domain.ErrInvalidCountry, http.StatusBadRequest, "invalid_country"},
	{domain.ErrUnknownCountry, http.StatusNotFound, "unknown_country"},
	{domain.ErrUnknownServer, http.StatusNotFound, "unknown_server"},
	{domain.ErrNoAlternativeCountry, http.StatusConflict, "no_alternative"},
	{domain.ErrNoAlternativeServer, http.StatusConflict, "no_alternative"},
	{domain.ErrNotConnected, http.StatusConflict, "not_connected"},
	{domain.ErrBusy, http.StatusConflict, "operation_in_progress"},
	{domain.ErrShuttingDown, http.StatusConflict, "shutting_down"},
	{domain.ErrTimeout, http.StatusGatewayTimeout, "connection_timeout"},
	{domain.ErrInvalidProfile, http.StatusBadGateway, "invalid_profile"},
	{domain.ErrConnectionFailed, http.StatusBadGateway, "connection_failed"},
}

// mapError exposes only the client-safe part of err.
func mapError(err error) (int, errorResponse) {
	var bad badRequest
	if errors.As(err, &bad) {
		return http.StatusBadRequest, errorResponse{"invalid_request", string(bad)}
	}
	for _, m := range errorMappings {
		if errors.Is(err, m.err) {
			return m.status, errorResponse{m.code, m.err.Error()}
		}
	}
	return http.StatusInternalServerError, errorResponse{"internal_error", "An unexpected error occurred."}
}

type countryResponse struct {
	Code    string `json:"code"`
	Servers int    `json:"servers"`
}

type countriesResponse struct {
	Countries []countryResponse `json:"countries"`
}

type serverResponse struct {
	Country string `json:"country"`
	Server  string `json:"server"`
}

type serversResponse struct {
	Servers []serverResponse `json:"servers"`
}

type connectionResponse struct {
	Status          domain.Status `json:"status"`
	PreviousCountry string        `json:"previous_country,omitempty"`
	Country         string        `json:"country,omitempty"`
	Server          string        `json:"server,omitempty"`
	PublicIP        string        `json:"public_ip,omitempty"`
	Interface       string        `json:"interface,omitempty"`
	ConnectedAt     string        `json:"connected_at,omitempty"`
	UptimeSeconds   *int64        `json:"uptime_seconds,omitempty"`
	PID             int           `json:"pid,omitempty"`
}

func connectionResult(conn domain.Connection, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return toConnection(conn), nil
}

func toConnection(c domain.Connection) connectionResponse {
	out := connectionResponse{
		Status: c.Status, PreviousCountry: c.PreviousCountry, Country: c.Country, Server: c.Server,
		PublicIP: c.PublicIP, Interface: c.Interface, PID: c.PID,
	}
	if !c.ConnectedAt.IsZero() {
		out.ConnectedAt = c.ConnectedAt.UTC().Format(time.RFC3339)
		// time.Since uses the monotonic clock, so NTP corrections do not skew it.
		uptime := int64(time.Since(c.ConnectedAt) / time.Second)
		out.UptimeSeconds = &uptime
	}
	return out
}
