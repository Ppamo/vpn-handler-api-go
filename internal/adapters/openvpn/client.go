// Package openvpn owns the OpenVPN child process and verifies its tunnel.
package openvpn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/filesystem"
	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

const (
	pollInterval      = 250 * time.Millisecond
	interfaceGoneWait = 3 * time.Second
	publicIPAttempts  = 3
	publicIPTimeout   = 10 * time.Second
	publicIPRetryWait = time.Second
)

// Config holds the fixed launch settings. None of it comes from API requests.
type Config struct {
	Binary            string
	CredentialsFile   string
	PIDFile           string
	Interface         string
	ConnectionTimeout time.Duration
	ShutdownTimeout   time.Duration
	// PublicIPEndpoint is empty when public IP verification is disabled.
	PublicIPEndpoint string
}

// Network inspects the host's network state.
type Network interface {
	// InterfaceExists reports whether the named interface is present.
	InterfaceExists(name string) (bool, error)
	// Address returns the IPv4 address of an interface that is up.
	Address(name string) (netip.Addr, bool)
	// RoutesFrom reports whether outbound traffic would leave from addr.
	RoutesFrom(addr netip.Addr) bool
	// PublicIP asks endpoint for the public address seen through an interface.
	PublicIP(ctx context.Context, name string, addr netip.Addr, endpoint string) (netip.Addr, error)
}

// Client implements ports.VPN with a single OpenVPN child.
type Client struct {
	cfg Config
	net Network
	log *slog.Logger

	op sync.Mutex // serializes Connect and Disconnect

	mu    sync.Mutex // guards the fields below; never held while waiting
	conn  domain.Connection
	child *process
}

// New returns a disconnected client.
func New(cfg Config, network Network, log *slog.Logger) *Client {
	return &Client{cfg: cfg, net: network, log: log, conn: domain.Connection{Status: domain.StatusDisconnected}}
}

// Status implements ports.VPN.
func (c *Client) Status(context.Context) (domain.Connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn, nil
}

// Validate implements ports.VPN.
func (c *Client) Validate(_ context.Context, server domain.Server) error {
	if err := c.validate(server); err != nil {
		return fmt.Errorf("%w: %s: %w", domain.ErrInvalidProfile, server.Name, err)
	}
	return nil
}

func (c *Client) validate(server domain.Server) error {
	data, err := filesystem.ReadTrusted(server.Profile)
	if err != nil {
		return err
	}
	if err := checkProfile(data); err != nil {
		return err
	}
	if err := filesystem.CheckCredentials(c.cfg.CredentialsFile); err != nil {
		return err
	}
	if _, err := exec.LookPath(c.cfg.Binary); err != nil {
		return err
	}
	if c.current() != nil {
		return nil // the interface is expected to exist: it is ours
	}
	exists, err := c.net.InterfaceExists(c.cfg.Interface)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("interface %s is managed by another process", c.cfg.Interface)
	}
	return nil
}

// Connect implements ports.VPN.
func (c *Client) Connect(ctx context.Context, server domain.Server) error {
	c.op.Lock()
	defer c.op.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", domain.ErrConnectionFailed, err)
	}

	target := domain.Connection{Status: domain.StatusConnecting, Country: server.Country, Server: server.Name}
	if old := c.current(); old != nil {
		rotating := target
		rotating.Status = domain.StatusRotating
		c.set(rotating)
		if err := c.stopChild(old); err != nil {
			return c.fail(err)
		}
	}
	c.set(target)
	c.log.Info("connecting", "server", server.Name)

	ctx, cancel := context.WithTimeout(ctx, c.cfg.ConnectionTimeout)
	defer cancel()
	if err := c.waitInterfaceGone(ctx); err != nil {
		return c.fail(err)
	}
	child, err := startProcess(c.command(server), c.cfg.PIDFile, c.log)
	if err != nil {
		return c.fail(fmt.Errorf("start OpenVPN: %w", err))
	}
	c.mu.Lock()
	c.child = child
	c.mu.Unlock()

	publicIP, err := c.verify(ctx, child)
	if err != nil {
		c.log.Warn("connection attempt failed", "server", server.Name, "error", err, "openvpn_output", child.out.recent())
		return c.fail(errors.Join(err, c.stopChild(child)))
	}

	connected := target
	connected.Status = domain.StatusConnected
	connected.Interface = c.cfg.Interface
	connected.ConnectedAt = time.Now()
	connected.PID = child.pid
	if publicIP.IsValid() {
		connected.PublicIP = publicIP.String()
	}
	c.set(connected)
	go c.watch(child)
	c.log.Info("connected", "server", server.Name, "pid", child.pid, "public_ip", connected.PublicIP)
	return nil
}

// Disconnect implements ports.VPN. It always runs to completion: it is bounded
// by the shutdown timeout, and stopping halfway would orphan the child.
func (c *Client) Disconnect(context.Context) error {
	c.op.Lock()
	defer c.op.Unlock()
	if child := c.current(); child != nil {
		c.set(domain.Connection{Status: domain.StatusDisconnecting})
		if err := c.stopChild(child); err != nil {
			return c.fail(err)
		}
		c.log.Info("disconnected")
	}
	c.set(domain.Connection{Status: domain.StatusDisconnected})
	return nil
}

// command builds the child. OpenVPN applies options in order, so the ones after
// --config override the profile.
func (c *Client) command(server domain.Server) *exec.Cmd {
	cmd := exec.Command(c.cfg.Binary,
		"--config", server.Profile,
		"--dev", c.cfg.Interface,
		"--dev-type", "tun",
		"--auth-user-pass", c.cfg.CredentialsFile,
		"--script-security", "1",
		"--verb", "3",
	)
	cmd.Dir = filepath.Dir(server.Profile)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd
}

// verify waits until the child's tunnel carries outbound traffic.
func (c *Client) verify(ctx context.Context, child *process) (netip.Addr, error) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	var addr netip.Addr
	for {
		var ok bool
		if addr, ok = c.net.Address(c.cfg.Interface); ok && c.net.RoutesFrom(addr) {
			break
		}
		select {
		case <-child.done:
			return netip.Addr{}, childExited(child)
		case <-ctx.Done():
			return netip.Addr{}, contextError(ctx, "waiting for the tunnel address and route")
		case <-ticker.C:
		}
	}

	var publicIP netip.Addr
	if c.cfg.PublicIPEndpoint != "" {
		var err error
		if publicIP, err = c.publicIP(ctx, child, addr); err != nil {
			return netip.Addr{}, err
		}
	}
	if child.exited() {
		return netip.Addr{}, childExited(child)
	}
	return publicIP, nil
}

// publicIP retries briefly because the first packets through a new tunnel are
// easily lost.
func (c *Client) publicIP(ctx context.Context, child *process, addr netip.Addr) (netip.Addr, error) {
	var last error
	for attempt := range publicIPAttempts {
		if attempt > 0 {
			select {
			case <-time.After(publicIPRetryWait):
			case <-child.done:
			case <-ctx.Done():
			}
		}
		if child.exited() {
			return netip.Addr{}, childExited(child)
		}
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, publicIPTimeout)
		ip, err := c.net.PublicIP(attemptCtx, c.cfg.Interface, addr, c.cfg.PublicIPEndpoint)
		cancel()
		if err == nil {
			return ip, nil
		}
		last = err
	}
	if ctx.Err() != nil {
		return netip.Addr{}, contextError(ctx, "verifying the public IP")
	}
	return netip.Addr{}, fmt.Errorf("verify public IP: %w", last)
}

func (c *Client) waitInterfaceGone(ctx context.Context) error {
	deadline := time.Now().Add(interfaceGoneWait)
	for {
		exists, err := c.net.InterfaceExists(c.cfg.Interface)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("interface %s is still in use", c.cfg.Interface)
		}
		select {
		case <-ctx.Done():
			return contextError(ctx, "waiting for the old interface to disappear")
		case <-time.After(pollInterval):
		}
	}
}

// watch reports an unexpected exit of a connected child. Deliberate stops change
// the status before signaling, which tells both cases apart.
func (c *Client) watch(child *process) {
	<-child.done
	c.mu.Lock()
	unexpected := c.child == child && c.conn.Status == domain.StatusConnected
	if unexpected {
		c.child = nil
		c.conn = domain.Connection{Status: domain.StatusFailed}
	}
	c.mu.Unlock()
	if unexpected {
		c.log.Error("OpenVPN exited unexpectedly", "pid", child.pid, "error", child.err, "openvpn_output", child.out.recent())
	}
}

// stopChild reaps child and forgets it. An unreapable child stays owned, so
// that no second one is started next to it.
func (c *Client) stopChild(child *process) error {
	if err := child.stop(c.cfg.ShutdownTimeout, c.log); err != nil {
		return err
	}
	c.mu.Lock()
	c.child = nil
	c.mu.Unlock()
	return nil
}

func (c *Client) current() *process {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.child
}

func (c *Client) set(conn domain.Connection) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn = conn
}

// fail records the failed state and classifies err for the API.
func (c *Client) fail(err error) error {
	c.set(domain.Connection{Status: domain.StatusFailed})
	if errors.Is(err, domain.ErrTimeout) {
		return err
	}
	return fmt.Errorf("%w: %w", domain.ErrConnectionFailed, err)
}

func childExited(child *process) error {
	return fmt.Errorf("OpenVPN exited before the tunnel was verified: %v", child.err)
}

func contextError(ctx context.Context, doing string) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %s", domain.ErrTimeout, doing)
	}
	return fmt.Errorf("%s: %w", doing, ctx.Err())
}
