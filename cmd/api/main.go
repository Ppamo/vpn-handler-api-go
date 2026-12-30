// Command api controls one NordVPN tunnel through an authenticated HTTP API.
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
	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/network"
	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/openvpn"
	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/wireguard"
	"github.com/Ppamo/vpn-handler-api-go/internal/application"
	"github.com/Ppamo/vpn-handler-api-go/internal/ports"
)

// tunnelCheckInterval separates the checks of a connected WireGuard tunnel.
const tunnelCheckInterval = 10 * time.Second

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
		log.Warn("not running as root: creating the tunnel will probably fail")
	}

	token, err := filesystem.ReadToken(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	if exists, err := (network.System{}).InterfaceExists(cfg.Interface); err != nil {
		return fmt.Errorf("list network interfaces: %w", err)
	} else if exists {
		return fmt.Errorf("interface %s already exists: another controller manages it", cfg.Interface)
	}

	// Listening first makes a second instance fail before touching shared files.
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	newVPN := newOpenVPN
	if cfg.VPNType == vpnWireGuard {
		newVPN = newWireGuard
	}
	vpn, inventory, cleanUp, err := newVPN(cfg, log)
	if err != nil {
		return err
	}
	defer cleanUp()
	if cfg.AutoConnectCountry != "" {
		if _, err := inventory.Servers(cfg.AutoConnectCountry); err != nil {
			return fmt.Errorf("auto_connect_country %q has no eligible servers", cfg.AutoConnectCountry)
		}
	}
	service := application.NewService(vpn, inventory, application.UniformPolicy{})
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
		WriteTimeout:   cfg.connectionTimeout() + 4*cfg.shutdownTimeout() + 30*time.Second,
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
	log.Info("listening", "address", listener.Addr().String(),
		"countries", len(countries), "servers", len(servers),
		"vpn_type", cfg.VPNType, "auto_connect_country", cfg.AutoConnectCountry)
	if cfg.AutoConnectCountry != "" {
		go service.KeepConnected(cfg.AutoConnectCountry)
	}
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

func (c config) connectionTimeout() time.Duration {
	return time.Duration(c.ConnectionTimeoutSeconds) * time.Second
}

func (c config) shutdownTimeout() time.Duration {
	return time.Duration(c.ShutdownTimeoutSeconds) * time.Second
}

// publicIPEndpoint is empty when verification is disabled.
func (c config) publicIPEndpoint() string {
	if !c.VerifyPublicIP {
		return ""
	}
	return c.PublicIPEndpoint
}

// newOpenVPN checks the OpenVPN settings and wires its adapters. The returned
// function removes the temporary files.
func newOpenVPN(cfg config, log *slog.Logger) (ports.VPN, ports.Inventory, func(), error) {
	fail := func(setting string, err error) (ports.VPN, ports.Inventory, func(), error) {
		return nil, nil, nil, fmt.Errorf("%s: %w", setting, err)
	}
	if err := filesystem.CheckCredentials(cfg.CredentialsFile); err != nil {
		return fail("credentials", err)
	}
	if err := checkBinary(cfg.OpenVPNBinary); err != nil {
		return fail("openvpn_binary", err)
	}
	inventory, err := filesystem.LoadInventory(cfg.ServersDirectory, cfg.restrictions, log)
	if err != nil {
		return fail("servers_directory", err)
	}
	removeRuntime, err := prepareRuntimeDirectory(cfg.RuntimeDirectory)
	if err != nil {
		return fail("runtime_directory", err)
	}
	pidFile := filepath.Join(cfg.RuntimeDirectory, "openvpn.pid")
	if err := os.Remove(pidFile); err == nil {
		log.Warn("removed a stale PID file; the previous run did not shut down cleanly", "path", pidFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		removeRuntime()
		return fail("runtime_directory", err)
	}
	return openvpn.New(openvpn.Config{
		Binary:            cfg.OpenVPNBinary,
		CredentialsFile:   cfg.CredentialsFile,
		PIDFile:           pidFile,
		Interface:         cfg.Interface,
		ConnectionTimeout: cfg.connectionTimeout(),
		ShutdownTimeout:   cfg.shutdownTimeout(),
		PublicIPEndpoint:  cfg.publicIPEndpoint(),
	}, network.System{}, log), inventory, removeRuntime, nil
}

// newWireGuard checks the WireGuard settings and wires its adapters.
func newWireGuard(cfg config, log *slog.Logger) (ports.VPN, ports.Inventory, func(), error) {
	if _, err := filesystem.ReadSecret(cfg.WireGuardPrivateKeyFile); err != nil {
		return nil, nil, nil, fmt.Errorf("wireguard_private_key_file: %w", err)
	}
	inventory, err := wireguard.LoadInventory(cfg.WireGuardServersFile, cfg.restrictions, log)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("wireguard_servers_file: %w", err)
	}
	tunnel := &wireguard.SystemTunnel{
		Interface:      cfg.Interface,
		Address:        cfg.WireGuardAddress,
		PrivateKeyFile: cfg.WireGuardPrivateKeyFile,
	}
	return wireguard.New(wireguard.Config{
		Interface:         cfg.Interface,
		PrivateKeyFile:    cfg.WireGuardPrivateKeyFile,
		ConnectionTimeout: cfg.connectionTimeout(),
		CheckInterval:     tunnelCheckInterval,
		PublicIPEndpoint:  cfg.publicIPEndpoint(),
		DownCommand:       cfg.TunnelDownCommand,
	}, inventory, tunnel, network.System{DNS: cfg.dns}, log), inventory, func() {}, nil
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
