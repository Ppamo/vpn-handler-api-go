package wireguard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/adapters/filesystem"
	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

const (
	pollInterval      = 250 * time.Millisecond
	probeTimeout      = 2 * time.Second
	publicIPAttempts  = 3
	publicIPTimeout   = 10 * time.Second
	publicIPRetryWait = time.Second
	maxFailedChecks   = 3
	downCommandLimit  = 5 * time.Second
)

// Config holds the fixed settings. None of it comes from API requests.
type Config struct {
	Interface         string
	PrivateKeyFile    string
	ConnectionTimeout time.Duration
	// CheckInterval separates the checks of a connected tunnel. WireGuard has no
	// session that could end, so only traffic shows whether a server is alive.
	CheckInterval time.Duration
	// PublicIPEndpoint is empty when public IP verification is disabled.
	PublicIPEndpoint string
	// DownCommand, when set, runs after a tunnel that was in use is gone.
	DownCommand []string
}

// Network inspects the host's network state.
type Network interface {
	// InterfaceExists reports whether the named interface is present.
	InterfaceExists(name string) (bool, error)
	// Address returns the IPv4 address of an interface that is up.
	Address(name string) (netip.Addr, bool)
	// RoutesFrom reports whether outbound traffic would leave from addr.
	RoutesFrom(addr netip.Addr) bool
	// Probe checks that a request through an interface is answered.
	Probe(ctx context.Context, name string) error
	// PublicIP asks endpoint for the public address seen through an interface.
	PublicIP(ctx context.Context, name string, addr netip.Addr, endpoint string) (netip.Addr, error)
}

// Client implements ports.VPN with a single WireGuard interface.
type Client struct {
	cfg       Config
	inventory *Inventory
	tunnel    Tunnel
	net       Network
	log       *slog.Logger

	op          sync.Mutex         // serializes Connect, Disconnect and teardown
	stopMonitor context.CancelFunc // guarded by op; nil unless a tunnel is up

	mu   sync.Mutex // guards conn; never held while waiting
	conn domain.Connection
}

// New returns a disconnected client.
func New(cfg Config, inventory *Inventory, tunnel Tunnel, network Network, log *slog.Logger) *Client {
	return &Client{cfg: cfg, inventory: inventory, tunnel: tunnel, net: network, log: log,
		conn: domain.Connection{Status: domain.StatusDisconnected}}
}

// Status implements ports.VPN.
func (c *Client) Status(context.Context) (domain.Connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn, nil
}

// Validate implements ports.VPN.
func (c *Client) Validate(_ context.Context, server domain.Server) error {
	if _, ok := c.inventory.Endpoint(server.Name); !ok {
		return fmt.Errorf("%w: %s has no endpoint", domain.ErrInvalidProfile, server.Name)
	}
	if _, err := filesystem.ReadSecret(c.cfg.PrivateKeyFile); err != nil {
		return fmt.Errorf("%w: %w", domain.ErrInvalidProfile, err)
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
	endpoint, ok := c.inventory.Endpoint(server.Name)
	if !ok {
		return fmt.Errorf("%w: %s has no endpoint", domain.ErrInvalidProfile, server.Name)
	}

	target := domain.Connection{Status: domain.StatusConnecting, Country: server.Country, Server: server.Name}
	if c.stopMonitor != nil {
		rotating := target
		rotating.Status = domain.StatusRotating
		c.set(rotating)
		if err := c.teardown(); err != nil {
			return c.fail(err)
		}
	}
	c.set(target)
	c.log.Info("connecting", "server", server.Name)

	ctx, cancel := context.WithTimeout(ctx, c.cfg.ConnectionTimeout)
	defer cancel()
	// An earlier failed cleanup may have left the interface behind.
	if err := c.tunnel.Down(); err != nil {
		return c.fail(err)
	}
	err := c.tunnel.Up(ctx, endpoint)
	var publicIP netip.Addr
	if err == nil {
		publicIP, err = c.verify(ctx)
	} else if ctx.Err() != nil {
		err = contextError(ctx, "creating the tunnel")
	}
	if err != nil {
		c.log.Warn("connection attempt failed", "server", server.Name, "error", err)
		return c.fail(errors.Join(err, c.tunnel.Down()))
	}

	connected := target
	connected.Status = domain.StatusConnected
	connected.Interface = c.cfg.Interface
	connected.ConnectedAt = time.Now()
	if publicIP.IsValid() {
		connected.PublicIP = publicIP.String()
	}
	c.set(connected)
	monitorCtx, stop := context.WithCancel(context.Background())
	c.stopMonitor = stop
	go c.monitor(monitorCtx, server.Name)
	c.log.Info("connected", "server", server.Name, "public_ip", connected.PublicIP)
	return nil
}

// Disconnect implements ports.VPN. It always runs to completion.
func (c *Client) Disconnect(context.Context) error {
	c.op.Lock()
	defer c.op.Unlock()
	if c.stopMonitor != nil {
		c.set(domain.Connection{Status: domain.StatusDisconnecting})
		if err := c.teardown(); err != nil {
			return c.fail(err)
		}
		c.log.Info("disconnected")
	} else if err := c.tunnel.Down(); err != nil {
		return c.fail(err)
	}
	c.set(domain.Connection{Status: domain.StatusDisconnected})
	return nil
}

// teardown removes the tunnel in use. The caller holds op.
func (c *Client) teardown() error {
	c.stopMonitor()
	c.stopMonitor = nil
	err := c.tunnel.Down()
	if len(c.cfg.DownCommand) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), downCommandLimit)
		defer cancel()
		if _, runErr := runCommand(ctx, c.cfg.DownCommand[0], c.cfg.DownCommand[1:]...); runErr != nil {
			c.log.Warn("tunnel_down_command failed", "error", runErr)
		}
	}
	return err
}

// verify waits until the tunnel carries outbound traffic.
func (c *Client) verify(ctx context.Context) (netip.Addr, error) {
	last := errors.New("the tunnel has no address or route")
	for {
		if addr, ok := c.net.Address(c.cfg.Interface); ok && c.net.RoutesFrom(addr) {
			if last = c.probe(ctx); last == nil {
				return c.publicIP(ctx, addr)
			}
		}
		select {
		case <-ctx.Done():
			return netip.Addr{}, fmt.Errorf("%w: %w", contextError(ctx, "waiting for the server to answer"), last)
		case <-time.After(pollInterval):
		}
	}
}

func (c *Client) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	return c.net.Probe(ctx, c.cfg.Interface)
}

func (c *Client) publicIP(ctx context.Context, addr netip.Addr) (netip.Addr, error) {
	if c.cfg.PublicIPEndpoint == "" {
		return netip.Addr{}, nil
	}
	var last error
	for attempt := range publicIPAttempts {
		if attempt > 0 {
			select {
			case <-time.After(publicIPRetryWait):
			case <-ctx.Done():
			}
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

// monitor tears the tunnel down when its server stops answering.
func (c *Client) monitor(ctx context.Context, server string) {
	ticker := time.NewTicker(c.cfg.CheckInterval)
	defer ticker.Stop()
	for failed := 0; failed < maxFailedChecks; {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := c.probe(ctx); err == nil {
			failed = 0
		} else if ctx.Err() == nil {
			failed++
			c.log.Warn("tunnel check failed", "server", server, "failed", failed, "limit", maxFailedChecks)
		}
	}
	c.op.Lock()
	defer c.op.Unlock()
	if ctx.Err() != nil {
		return // replaced or stopped while waiting
	}
	c.log.Error("the server stopped answering", "server", server)
	c.set(domain.Connection{Status: domain.StatusFailed})
	if err := c.teardown(); err != nil {
		c.log.Error("could not remove the tunnel", "error", err)
	}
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

func contextError(ctx context.Context, doing string) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %s", domain.ErrTimeout, doing)
	}
	return fmt.Errorf("%s: %w", doing, ctx.Err())
}
