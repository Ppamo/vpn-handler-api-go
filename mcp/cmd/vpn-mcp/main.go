// Command vpn-mcp is an MCP server that controls the VPN through its control API.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/adapters/countries"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/adapters/mcp"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/adapters/vpnapi"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/application"
)

const (
	version = "1.0.0"
	// shutdownTimeout is shorter than the 10 seconds that Docker waits. A change
	// that is still running goes on in the API.
	shutdownTimeout = 5 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "vpn-mcp:", err)
		os.Exit(1)
	}
}

// run serves until ctx ends. Standard output belongs to the protocol, so the log
// goes to stderr.
func run(ctx context.Context, getenv func(string) string, stderr io.Writer) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: cfg.logLevel}))
	service := application.NewService(vpnapi.New(cfg.apiURL, cfg.apiToken), countries.Names{})
	server := mcp.NewServer(service, version, log)

	if cfg.transport == transportStdio {
		log.Info("started", "transport", cfg.transport, "version", version)
		if err := mcp.ServeStdio(ctx, server); err != nil && ctx.Err() == nil {
			return err
		}
		return nil
	}
	return serveHTTP(ctx, cfg.listen, mcp.NewHTTPHandler(server, cfg.mcpToken, log), log)
}

func serveHTTP(ctx context.Context, address string, handler http.Handler, log *slog.Logger) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	// There is no write timeout, because a change can take almost a minute.
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	log.Info("started", "transport", transportHTTP, "listen", listener.Addr().String(), "version", version)

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("stopping")
	deadline, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(deadline); errors.Is(err, context.DeadlineExceeded) {
		return server.Close()
	} else if err != nil {
		return err
	}
	return nil
}
