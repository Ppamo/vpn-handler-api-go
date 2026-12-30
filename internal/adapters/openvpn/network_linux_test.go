package openvpn

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// TestPublicIPIsBoundToTheInterface uses the loopback interface as the tunnel.
func TestPublicIPIsBoundToTheInterface(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "192.0.2.20")
	}))
	defer server.Close()
	local := netip.MustParseAddr("127.0.0.1")

	ip, err := SystemNetwork{}.PublicIP(context.Background(), "lo", local, server.URL)
	if err != nil || ip.String() != "192.0.2.20" {
		t.Errorf("through lo: %v, %v", ip, err)
	}
	if _, err := (SystemNetwork{}).PublicIP(context.Background(), "tun987", local, server.URL); err == nil {
		t.Error("a missing interface must fail instead of using another route")
	}
}
