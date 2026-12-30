package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	serverPort     = "51820"
	mtu            = "1420"
	keepalive      = "25"
	commandTimeout = 5 * time.Second
)

// Tunnel creates and removes the managed interface.
type Tunnel interface {
	// Up creates the interface and routes outbound traffic through it. After an
	// error, Down removes whatever was created.
	Up(ctx context.Context, endpoint Endpoint) error
	// Down removes the interface and its routes. It succeeds when there are none.
	Down() error
}

// runner runs one command and returns its standard output.
type runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// SystemTunnel is the real Tunnel. It uses the ip and wg tools.
type SystemTunnel struct {
	Interface      string
	Address        string // tunnel address in CIDR notation
	PrivateKeyFile string

	run     runner
	created bool
	route   string // endpoint route to remove, if any
}

// Up implements Tunnel. Like OpenVPN's "redirect-gateway def1", it adds two /1
// routes that win over the default route without replacing it.
func (t *SystemTunnel) Up(ctx context.Context, endpoint Endpoint) error {
	via, err := t.defaultRoute(ctx)
	if err != nil {
		return err
	}
	if _, err := t.command(ctx, "ip", "link", "add", "dev", t.Interface, "type", "wireguard"); err != nil {
		return err
	}
	t.created = true
	host := endpoint.Address.String()
	for _, args := range [][]string{
		{"wg", "set", t.Interface, "private-key", t.PrivateKeyFile, "peer", endpoint.PublicKey,
			"endpoint", host + ":" + serverPort, "allowed-ips", "0.0.0.0/0", "persistent-keepalive", keepalive},
		{"ip", "address", "add", t.Address, "dev", t.Interface},
		{"ip", "link", "set", "dev", t.Interface, "mtu", mtu, "up"},
		append([]string{"ip", "route", "replace", host + "/32"}, via...),
		{"ip", "route", "add", "0.0.0.0/1", "dev", t.Interface},
		{"ip", "route", "add", "128.0.0.0/1", "dev", t.Interface},
	} {
		if _, err := t.command(ctx, args[0], args[1:]...); err != nil {
			return err
		}
		if args[2] == "replace" {
			t.route = host + "/32"
		}
	}
	return nil
}

// Down implements Tunnel. It ignores the caller's deadline on purpose: stopping
// halfway would leave a tunnel that nobody manages.
func (t *SystemTunnel) Down() error {
	var errs []error
	if t.created {
		if _, err := t.command(context.Background(), "ip", "link", "delete", "dev", t.Interface); err != nil {
			errs = append(errs, err)
		} else {
			t.created = false
		}
	}
	if t.route != "" {
		if _, err := t.command(context.Background(), "ip", "route", "delete", t.route); err != nil {
			errs = append(errs, err)
		}
		t.route = ""
	}
	return errors.Join(errs...)
}

// defaultRoute returns the route arguments that reach the server outside the
// tunnel.
func (t *SystemTunnel) defaultRoute(ctx context.Context) ([]string, error) {
	out, err := t.command(ctx, "ip", "-4", "-json", "route", "show", "default")
	if err != nil {
		return nil, err
	}
	var routes []struct {
		Gateway string `json:"gateway"`
		Device  string `json:"dev"`
	}
	if err := json.Unmarshal(out, &routes); err != nil {
		return nil, fmt.Errorf("read the default route: %w", err)
	}
	if len(routes) == 0 || routes[0].Device == "" {
		return nil, errors.New("there is no default route")
	}
	if routes[0].Gateway == "" {
		return []string{"dev", routes[0].Device}, nil
	}
	return []string{"via", routes[0].Gateway, "dev", routes[0].Device}, nil
}

func (t *SystemTunnel) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	run := t.run
	if run == nil {
		run = runCommand
	}
	return run(ctx, name, args...)
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		detail := ""
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			detail = ": " + strings.TrimSpace(string(exit.Stderr))
		}
		return nil, fmt.Errorf("%s %s: %w%s", name, strings.Join(args, " "), err, detail)
	}
	return out, nil
}
