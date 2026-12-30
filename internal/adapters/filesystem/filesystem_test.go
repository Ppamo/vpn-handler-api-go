package filesystem

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

func write(t *testing.T, path, content string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInventoryIndexesOnlyTrustedAllowedUDPProfiles(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"de1234.nordvpn.com.udp.ovpn", "de1235.nordvpn.com.udp1194.ovpn", "de1236.nordvpn.com.ovpn",
		"us-ca12.nordvpn.com.udp.ovpn", "cl1.nordvpn.com.udp.ovpn",
		"nl1.nordvpn.com.tcp.ovpn", "readme.txt", "evil.example.com.udp.ovpn",
	} {
		write(t, filepath.Join(root, name), "x", 0o600)
	}
	write(t, filepath.Join(root, "fr1.nordvpn.com.udp.ovpn"), "x", 0o666)
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "jp1.nordvpn.com.udp.ovpn")); err != nil {
		t.Fatal(err)
	}

	inv, err := LoadInventory(root, domain.RotationFilters{Exclude: []string{"cl"}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	countries, _ := inv.Countries()
	if len(countries) != 2 || countries[0] != (domain.Country{Code: "de", Servers: 3}) || countries[1] != (domain.Country{Code: "us", Servers: 1}) {
		t.Errorf("countries: %+v", countries)
	}
	server, err := inv.FindServer("de1234.nordvpn.com")
	if err != nil || server.Country != "de" || server.Profile != filepath.Join(root, "de1234.nordvpn.com.udp.ovpn") {
		t.Errorf("find: %+v, %v", server, err)
	}
	for _, name := range []string{
		"cl1.nordvpn.com", "fr1.nordvpn.com", "jp1.nordvpn.com", "nl1.nordvpn.com",
		"DE1234.nordvpn.com", "de1234.nordvpn.com.udp.ovpn", "../de1234.nordvpn.com", "",
	} {
		if _, err := inv.FindServer(name); !errors.Is(err, domain.ErrUnknownServer) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := inv.Servers("cl"); !errors.Is(err, domain.ErrUnknownCountry) {
		t.Errorf("excluded country: %v", err)
	}
}

func TestInventoryRejectsUnusableDirectories(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	if _, err := LoadInventory(t.TempDir(), domain.RotationFilters{}, log); err == nil {
		t.Error("empty directory accepted")
	}
	if _, err := LoadInventory(filepath.Join(t.TempDir(), "missing"), domain.RotationFilters{}, log); err == nil {
		t.Error("missing directory accepted")
	}
	root := t.TempDir()
	write(t, filepath.Join(root, "de1.nordvpn.com.udp.ovpn"), "x", 0o600)
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInventory(root, domain.RotationFilters{}, log); err == nil {
		t.Error("world-writable directory accepted")
	}
}

func TestSecrets(t *testing.T) {
	dir := t.TempDir()
	good := strings.Repeat("a", 64)
	if got, err := ReadToken(write(t, filepath.Join(dir, "t1"), good+"\n", 0o600)); err != nil || got != good {
		t.Errorf("token: %v", err)
	}
	for name, content := range map[string]string{"short": "abc", "lines": good + "\n" + good, "space": good + " x", "empty": ""} {
		_, err := ReadToken(write(t, filepath.Join(dir, name), content, 0o600))
		if err == nil || strings.Contains(err.Error(), good) {
			t.Errorf("token %s: %v", name, err)
		}
	}
	if _, err := ReadToken(write(t, filepath.Join(dir, "open"), good, 0o644)); err == nil {
		t.Error("world-readable token accepted")
	}

	if err := CheckCredentials(write(t, filepath.Join(dir, "c1"), "user\npass\n", 0o600)); err != nil {
		t.Error(err)
	}
	for name, content := range map[string]string{"one": "secretuser\n", "blank": "secretuser\n\n", "three": "secretuser\nb\nc\n"} {
		err := CheckCredentials(write(t, filepath.Join(dir, "c"+name), content, 0o600))
		if err == nil || strings.Contains(err.Error(), "secretuser") {
			t.Errorf("credentials %s: %v", name, err)
		}
	}
}
