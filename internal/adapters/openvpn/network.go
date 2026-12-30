package openvpn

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

// SystemNetwork is the real Network.
type SystemNetwork struct{}

// InterfaceExists implements Network.
func (SystemNetwork) InterfaceExists(name string) (bool, error) {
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

// Address implements Network.
func (SystemNetwork) Address(name string) (netip.Addr, bool) {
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

// RoutesFrom implements Network. Connecting a UDP socket makes the kernel choose
// a route and source address without sending any packet.
func (SystemNetwork) RoutesFrom(addr netip.Addr) bool {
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

// PublicIP implements Network. Only the HTTP connection is bound to the
// interface; the endpoint's name is resolved with the system's DNS settings.
func (SystemNetwork) PublicIP(ctx context.Context, name string, addr netip.Addr, endpoint string) (netip.Addr, error) {
	dialer := &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: addr.AsSlice()},
		Control: func(_, _ string, raw syscall.RawConn) error {
			var bindErr error
			if err := raw.Control(func(fd uintptr) { bindErr = bindToDevice(fd, name) }); err != nil {
				return err
			}
			return bindErr
		},
	}
	return fetchPublicIP(ctx, dialer, endpoint)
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
