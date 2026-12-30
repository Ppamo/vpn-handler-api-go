// Package network inspects interfaces and routes, and sends the requests that
// verify a tunnel.
package network

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// System inspects and uses the host's real network.
type System struct {
	// DNS, when valid, resolves names through the tunnel instead of the system's
	// DNS settings.
	DNS netip.Addr
}

// InterfaceExists reports whether the named interface is present.
func (System) InterfaceExists(name string) (bool, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, i := range interfaces {
		if i.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// Address returns the IPv4 address of an interface that is up.
func (System) Address(name string) (netip.Addr, bool) {
	i, err := net.InterfaceByName(name)
	if err != nil || i.Flags&net.FlagUp == 0 {
		return netip.Addr{}, false
	}
	addrs, err := i.Addrs()
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil && prefix.Addr().Is4() {
			return prefix.Addr(), true
		}
	}
	return netip.Addr{}, false
}

// routeProbes has one address in each half of the IPv4 space, because
// "redirect-gateway def1" installs two /1 routes.
var routeProbes = []string{"1.1.1.1:53", "198.51.100.1:53"}

// RoutesFrom reports whether outbound traffic would leave from addr. Connecting a UDP socket makes the kernel choose
// a route and source address without sending any packet.
func (System) RoutesFrom(addr netip.Addr) bool {
	for _, probe := range routeProbes {
		conn, err := net.Dial("udp4", probe)
		if err != nil {
			return false
		}
		local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		conn.Close()
		if local != addr {
			return false
		}
	}
	return true
}

// PublicIP asks endpoint for the public address seen through an interface. The
// HTTP connection is bound to the interface.
func (n System) PublicIP(ctx context.Context, name string, addr netip.Addr, endpoint string) (netip.Addr, error) {
	dialer := boundDialer(name)
	dialer.LocalAddr = &net.TCPAddr{IP: addr.AsSlice()}
	if n.DNS.IsValid() {
		dialer.Resolver = n.resolver(name)
	}
	return fetchPublicIP(ctx, dialer, endpoint)
}

// probeName only has to resolve; its addresses are ignored.
const probeName = "nordvpn.com."

// Probe checks that the DNS server answers through an interface.
func (n System) Probe(ctx context.Context, name string) error {
	_, err := n.resolver(name).LookupNetIP(ctx, "ip4", probeName)
	return err
}

func (n System) resolver(name string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, protocol, _ string) (net.Conn, error) {
			return boundDialer(name).DialContext(ctx, protocol, netip.AddrPortFrom(n.DNS, 53).String())
		},
	}
}

func boundDialer(name string) *net.Dialer {
	return &net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) { bindErr = bindToDevice(fd, name) }); err != nil {
			return err
		}
		return bindErr
	}}
}

func fetchPublicIP(ctx context.Context, dialer *net.Dialer, endpoint string) (netip.Addr, error) {
	client := &http.Client{
		// A dedicated transport ignores proxy variables and never reuses a
		// connection from an earlier tunnel.
		Transport: &http.Transport{
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", address)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return netip.Addr{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("public IP endpoint returned status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 64))
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return netip.Addr{}, fmt.Errorf("public IP endpoint did not return a public IPv4 address")
	}
	return ip, nil
}
