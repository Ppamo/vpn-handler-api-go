package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	transportHTTP  = "http"
	transportStdio = "stdio"
)

type config struct {
	apiURL    string
	apiToken  string
	transport string
	listen    string // HTTP only
	mcpToken  string // HTTP only
	logLevel  slog.Level
}

var logLevels = map[string]slog.Level{
	"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError,
}

// loadConfig reads the settings and reports everything that is wrong with them.
// An empty variable counts as missing, as Docker Compose sets them.
func loadConfig(getenv func(string) string) (config, error) {
	var errs []error
	value := func(name, fallback string) string {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			return v
		}
		return fallback
	}
	token := func(name string) string {
		t, err := readToken(name, value(name, ""))
		errs = append(errs, err)
		return t
	}

	c := config{
		apiURL:    value("VPN_API_URL", ""),
		apiToken:  token("VPN_API_TOKEN_FILE"),
		transport: value("VPN_MCP_TRANSPORT", transportHTTP),
	}
	errs = append(errs, checkURL(c.apiURL))

	switch c.transport {
	case transportHTTP:
		c.listen = value("VPN_MCP_LISTEN", "127.0.0.1:8090")
		errs = append(errs, checkListen(c.listen))
		c.mcpToken = token("VPN_MCP_TOKEN_FILE")
		if c.mcpToken != "" && c.mcpToken == c.apiToken {
			errs = append(errs, errors.New("VPN_MCP_TOKEN_FILE and VPN_API_TOKEN_FILE must hold different tokens"))
		}
	case transportStdio:
	default:
		errs = append(errs, fmt.Errorf("VPN_MCP_TRANSPORT must be http or stdio, not %q", c.transport))
	}

	name := value("VPN_MCP_LOG_LEVEL", "info")
	level, ok := logLevels[name]
	if !ok {
		errs = append(errs, fmt.Errorf("VPN_MCP_LOG_LEVEL must be debug, info, warn or error, not %q", name))
	}
	c.logLevel = level
	return c, errors.Join(errs...)
}

// checkURL never repeats the value, which could carry a password.
func checkURL(value string) error {
	if value == "" {
		return errors.New("VPN_API_URL is required, for example http://192.168.1.10:8080")
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("VPN_API_URL must look like http://192.168.1.10:8080")
	}
	return nil
}

func checkListen(value string) error {
	_, port, err := net.SplitHostPort(value)
	if err == nil {
		_, err = strconv.ParseUint(port, 10, 16)
	}
	if err != nil {
		return fmt.Errorf("VPN_MCP_LISTEN must be an address and a port, such as 127.0.0.1:8090, not %q", value)
	}
	return nil
}

func readToken(name, path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("%s: %s is empty", name, path)
	}
	for _, r := range token {
		if r <= ' ' || r > '~' {
			return "", fmt.Errorf("%s: %s must hold one token, without spaces or special characters", name, path)
		}
	}
	return token, nil
}
