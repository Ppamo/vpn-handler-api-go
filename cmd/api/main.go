// Command api controls one NordVPN OpenVPN tunnel through a loopback HTTP API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/filesystem"
	httpapi "github.com/Ppamo/vpn-handler-api-go/internal/adapters/http"
	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/openvpn"
	"github.com/Ppamo/vpn-handler-api-go/internal/application"
)

func main() {
	configPath := flag.String("config", "/etc/nordvpn/api.json", "path to the JSON configuration file")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "unexpected arguments:", flag.Args())
		os.Exit(2)
	}

	// SIGHUP arrives when the SSH session that started the program ends. The
	// signals stay captured during cleanup, so repeating Ctrl+C cannot cut it short.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, *configPath, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "nordvpn-api:", err)
		os.Exit(1)
	}
}

// run serves the API until ctx is done and then cleans up. ready, when set,
// receives the listening address.
func run(ctx context.Context, configPath string, logOutput io.Writer, ready func(net.Addr)) (err error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	log := slog.New(slog.NewTextHandler(logOutput, &slog.HandlerOptions{Level: cfg.logLevel}))
	if os.Geteuid() != 0 {
		log.Warn("not running as root: OpenVPN will probably fail to create the tunnel")
	}

	token, err := filesystem.ReadToken(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	if err := filesystem.CheckCredentials(cfg.CredentialsFile); err != nil {
		return fmt.Errorf("credentials: %w", err)
	}
	if err := checkBinary(cfg.OpenVPNBinary); err != nil {
		return fmt.Errorf("openvpn_binary: %w", err)
	}
	inventory, err := filesystem.LoadInventory(cfg.ServersDirectory, cfg.restrictions, log)
	if err != nil {
		return fmt.Errorf("servers_directory: %w", err)
	}
	network := openvpn.SystemNetwork{}
	switch exists, err := network.InterfaceExists(cfg.Interface); {
	case err != nil:
		return fmt.Errorf("list network interfaces: %w", err)
	case exists:
		return fmt.Errorf("interface %s already exists: another controller manages it", cfg.Interface)
	}

	// Listening first makes a second instance fail before touching shared files.
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	removeRuntime, err := prepareRuntimeDirectory(cfg.RuntimeDirectory)
	if err != nil {
		return fmt.Errorf("runtime_directory: %w", err)
	}
	defer removeRuntime()
	pidFile := filepath.Join(cfg.RuntimeDirectory, "openvpn.pid")
	if err := os.Remove(pidFile); err == nil {
		log.Warn("removed a stale PID file; the previous run did not shut down cleanly", "path", pidFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("runtime_directory: %w", err)
	}

	connectionTimeout := time.Duration(cfg.ConnectionTimeoutSeconds) * time.Second
	shutdownTimeout := time.Duration(cfg.ShutdownTimeoutSeconds) * time.Second
	vpnConfig := openvpn.Config{
		Binary:            cfg.OpenVPNBinary,
		CredentialsFile:   cfg.CredentialsFile,
		PIDFile:           pidFile,
		Interface:         cfg.Interface,
		ConnectionTimeout: connectionTimeout,
		ShutdownTimeout:   shutdownTimeout,
	}
	if cfg.VerifyPublicIP {
		vpnConfig.PublicIPEndpoint = cfg.PublicIPEndpoint
	}
	service := application.NewService(openvpn.New(vpnConfig, network, log), inventory, application.UniformPolicy{})
	// Runs on every exit path, before the runtime directory is removed.
	defer func() {
		if stopErr := service.Shutdown(); stopErr != nil {
			err = errors.Join(err, fmt.Errorf("stop tunnel: %w", stopErr))
		}
		log.Info("stopped")
	}()

	server := &http.Server{
		Handler:           httpapi.NewHandler(service, token, log),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// Must outlast the slowest mutation: stop the old child, connect, clean up.
		WriteTimeout:   connectionTimeout + 4*shutdownTimeout + 30*time.Second,
		IdleTimeout:    time.Minute,
		MaxHeaderBytes: 16 << 10,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	serveError := make(chan error, 1)
	go func() { serveError <- server.Serve(listener) }()

	countries, _ := inventory.Countries()
	servers, _ := inventory.Servers("")
	if len(servers) == 0 {
		log.Warn("the configured country restrictions leave no eligible servers")
	}
	log.Info("listening, tunnel disconnected", "address", listener.Addr().String(),
		"countries", len(countries), "servers", len(servers))
	if ready != nil {
		ready(listener.Addr())
	}

	select {
	case err := <-serveError:
		return fmt.Errorf("HTTP server: %w", err)
	case <-ctx.Done():
	}
	log.Info("shutting down")
	stopErr := service.Shutdown()
	drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(drain); err != nil {
		server.Close()
	}
	return stopErr
}

func checkBinary(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	if err := filesystem.CheckTrusted(info); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	_, err = exec.LookPath(path)
	return err
}

// prepareRuntimeDirectory creates path with mode 0700, or accepts an existing
// directory that is already private. It never changes permissions, so a
// mistaken setting such as /run cannot damage the system. The returned function
// removes the directory if it was created here and is empty.
func prepareRuntimeDirectory(path string) (func(), error) {
	err := os.Mkdir(path, 0o700)
	if err == nil {
		return func() { os.Remove(path) }, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("%s exists but is not a directory with mode 0700", path)
	}
	if err := filesystem.CheckTrusted(info); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return func() {}, nil
}
