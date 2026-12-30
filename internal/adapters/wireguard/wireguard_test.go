package wireguard

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

const (
	key  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	list = "# comment\n\nde2.nordvpn.com 192.0.2.2 " + key + "\nde1.nordvpn.com 192.0.2.1 " + key + "\nuk7.nordvpn.com 192.0.2.7 " + key + "\n"
)

func write(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, content string, restrictions domain.RotationFilters) (*Inventory, error) {
	t.Helper()
	return LoadInventory(write(t, content, 0o600), restrictions, slog.New(slog.DiscardHandler))
}

func TestInventory(t *testing.T) {
	inv, err := load(t, list, domain.RotationFilters{Exclude: []string{"uk"}})
	if err != nil {
		t.Fatal(err)
	}
	countries, _ := inv.Countries()
	if !slices.Equal(countries, []domain.Country{{Code: "de", Servers: 2}}) {
		t.Errorf("countries: %+v", countries)
	}
	servers, err := inv.Servers("de")
	if err != nil || len(servers) != 2 || servers[0].Name != "de1.nordvpn.com" {
		t.Errorf("servers: %+v, %v", servers, err)
	}
	if _, err := inv.Servers("uk"); !errors.Is(err, domain.ErrUnknownCountry) {
		t.Errorf("excluded country: %v", err)
	}
	for _, name := range []string{"uk7.nordvpn.com", "../de1.nordvpn.com", "", "DE1.nordvpn.com"} {
		if _, err := inv.FindServer(name); !errors.Is(err, domain.ErrUnknownServer) {
			t.Errorf("%q: %v", name, err)
		}
		if _, ok := inv.Endpoint(name); ok {
			t.Errorf("%q has an endpoint", name)
		}
	}
	server, err := inv.FindServer("de2.nordvpn.com")
	endpoint, ok := inv.Endpoint("de2.nordvpn.com")
	if err != nil || server.Country != "de" || !ok || endpoint.Address.String() != "192.0.2.2" {
		t.Errorf("got %+v, %v, %+v", server, err, endpoint)
	}
}

func TestInventoryRejectsMalformedLists(t *testing.T) {
	for _, content := range []string{
		"", "# only a comment\n", "de1.nordvpn.com 192.0.2.1\n", "de1.nordvpn.com ::1 " + key + "\n",
		"de1.nordvpn.com 192.0.2.1 short\n", "evil.example.com 192.0.2.1 " + key + "\n",
		"de1.nordvpn.com 127.0.0.1 " + key + "\n", list + "--help 192.0.2.1 " + key + "\n",
	} {
		if _, err := load(t, content, domain.RotationFilters{}); err == nil {
			t.Errorf("accepted %q", content)
		}
	}
	writable := write(t, list, 0o600)
	os.Chmod(writable, 0o666)
	if _, err := LoadInventory(writable, domain.RotationFilters{}, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("accepted a list that anyone can change")
	}
}

func TestSystemTunnelCommands(t *testing.T) {
	var got []string
	failOn := ""
	tunnel := &SystemTunnel{Interface: "wg0", Address: "10.5.0.2/32", PrivateKeyFile: "/key"}
	tunnel.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if strings.Contains(line, "route show") {
			return []byte(`[{"dst":"default","gateway":"192.0.2.254","dev":"eth0","flags":[]}]`), nil
		}
		got = append(got, line)
		if failOn != "" && strings.Contains(line, failOn) {
			return nil, errors.New("refused")
		}
		return nil, nil
	}
	endpoint := Endpoint{Address: netip.MustParseAddr("192.0.2.1"), PublicKey: key}
	if err := tunnel.Up(context.Background(), endpoint); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.Down(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip link add dev wg0 type wireguard",
		"wg set wg0 private-key /key peer " + key + " endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25",
		"ip address add 10.5.0.2/32 dev wg0",
		"ip link set dev wg0 mtu 1420 up",
		"ip route replace 192.0.2.1/32 via 192.0.2.254 dev eth0",
		"ip route add 0.0.0.0/1 dev wg0",
		"ip route add 128.0.0.0/1 dev wg0",
		"ip link delete dev wg0",
		"ip route delete 192.0.2.1/32",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got:\n%s", strings.Join(got, "\n"))
	}

	// An interface that somebody else created must never be deleted.
	got, failOn = nil, "link add"
	if tunnel.Up(context.Background(), endpoint) == nil {
		t.Error("Up must report the failure")
	}
	if err := tunnel.Down(); err != nil || len(got) != 1 {
		t.Errorf("Down touched a foreign interface: %v, %v", got, err)
	}
	// A failure halfway is cleaned up.
	got, failOn = nil, "0.0.0.0/1"
	if tunnel.Up(context.Background(), endpoint) == nil {
		t.Error("Up must report the failure")
	}
	if err := tunnel.Down(); err != nil || !slices.Equal(got[len(got)-2:], want[len(want)-2:]) {
		t.Errorf("incomplete cleanup: %v, %v", got, err)
	}
}

type fakeTunnel struct {
	up  atomic.Bool
	ups atomic.Int32
	err error
}

func (f *fakeTunnel) Up(context.Context, Endpoint) error {
	if f.up.Swap(true) {
		panic("two tunnels at once")
	}
	f.ups.Add(1)
	return f.err
}
func (f *fakeTunnel) Down() error { f.up.Store(false); return nil }

type fakeNetwork struct {
	tunnel   *fakeTunnel
	silent   atomic.Bool
	publicIP error
}

func (n *fakeNetwork) InterfaceExists(string) (bool, error) { return n.tunnel.up.Load(), nil }
func (n *fakeNetwork) Address(string) (netip.Addr, bool) {
	return netip.MustParseAddr("10.5.0.2"), n.tunnel.up.Load()
}
func (n *fakeNetwork) RoutesFrom(netip.Addr) bool { return true }
func (n *fakeNetwork) Probe(ctx context.Context, _ string) error {
	if n.silent.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}
func (n *fakeNetwork) PublicIP(context.Context, string, netip.Addr, string) (netip.Addr, error) {
	return netip.MustParseAddr("192.0.2.20"), n.publicIP
}

type fixture struct {
	*Client
	tunnel *fakeTunnel
	net    *fakeNetwork
	marker string // grows by one line for each run of the down command
}

func setup(t *testing.T) *fixture {
	t.Helper()
	inv, err := load(t, list, domain.RotationFilters{})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{tunnel: &fakeTunnel{}, marker: filepath.Join(t.TempDir(), "marker")}
	f.net = &fakeNetwork{tunnel: f.tunnel}
	f.Client = New(Config{
		Interface: "wg0", PrivateKeyFile: write(t, key, 0o600), ConnectionTimeout: 300 * time.Millisecond,
		CheckInterval: 5 * time.Millisecond, PublicIPEndpoint: "https://ip.invalid",
		DownCommand: []string{"/bin/sh", "-c", "echo x >> " + f.marker},
	}, inv, f.tunnel, f.net, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { f.Disconnect(context.Background()) })
	return f
}

func (f *fixture) downs() int                { data, _ := os.ReadFile(f.marker); return len(data) / 2 }
func (f *fixture) status() domain.Connection { c, _ := f.Status(context.Background()); return c }

func TestConnectReplaceAndDisconnect(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	server := domain.Server{Country: "de", Name: "de1.nordvpn.com"}
	if err := f.Validate(ctx, server); err != nil {
		t.Fatal(err)
	}
	if err := f.Connect(ctx, server); err != nil {
		t.Fatal(err)
	}
	conn := f.status()
	if conn.Status != domain.StatusConnected || conn.Interface != "wg0" || conn.PublicIP != "192.0.2.20" || conn.PID != 0 || conn.ConnectedAt.IsZero() {
		t.Errorf("got %+v", conn)
	}
	if f.downs() != 0 {
		t.Error("the down command ran without a previous tunnel")
	}
	if err := f.Connect(ctx, domain.Server{Country: "uk", Name: "uk7.nordvpn.com"}); err != nil {
		t.Fatal(err)
	}
	if f.status().Server != "uk7.nordvpn.com" || f.downs() != 1 {
		t.Errorf("got %+v after %d down commands", f.status(), f.downs())
	}
	for range 2 {
		if err := f.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.status() != (domain.Connection{Status: domain.StatusDisconnected}) || f.tunnel.up.Load() || f.downs() != 2 {
		t.Errorf("got %+v after %d down commands", f.status(), f.downs())
	}
}

func TestFailedAttemptsAreCleanedUp(t *testing.T) {
	server := domain.Server{Country: "de", Name: "de1.nordvpn.com"}
	for name, tc := range map[string]struct {
		prepare func(*fixture)
		want    error
	}{
		"silent server": {func(f *fixture) { f.net.silent.Store(true) }, domain.ErrTimeout},
		"setup error":   {func(f *fixture) { f.tunnel.err = errors.New("refused") }, domain.ErrConnectionFailed},
	} {
		f := setup(t)
		tc.prepare(f)
		if err := f.Connect(context.Background(), server); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v", name, err)
		}
		if f.status() != (domain.Connection{Status: domain.StatusFailed}) || f.tunnel.up.Load() {
			t.Errorf("%s: left %+v", name, f.status())
		}
	}
	f := setup(t)
	if err := f.Validate(context.Background(), domain.Server{Name: "xx1.nordvpn.com"}); !errors.Is(err, domain.ErrInvalidProfile) {
		t.Errorf("unknown server: %v", err)
	}
	os.Chmod(f.cfg.PrivateKeyFile, 0o644)
	if err := f.Validate(context.Background(), server); !errors.Is(err, domain.ErrInvalidProfile) {
		t.Errorf("readable key: %v", err)
	}
}

func TestDeadServerIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t)
		if err := f.Connect(context.Background(), domain.Server{Country: "de", Name: "de1.nordvpn.com"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if f.status().Status != domain.StatusConnected {
			t.Fatal("a healthy tunnel was dropped")
		}
		f.net.silent.Store(true)
		time.Sleep(time.Minute)
		f.op.Lock() // wait for the teardown
		f.op.Unlock()
		if f.status() != (domain.Connection{Status: domain.StatusFailed}) || f.tunnel.up.Load() || f.downs() != 1 {
			t.Errorf("got %+v after %d down commands", f.status(), f.downs())
		}
	})
}
