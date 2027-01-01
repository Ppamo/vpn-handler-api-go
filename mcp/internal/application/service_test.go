package application

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/testsupport"
)

func newService(codes ...string) (*Service, *testsupport.Controller) {
	vpn := &testsupport.Controller{Selection: testsupport.Countries(codes...)}
	return NewService(vpn, testsupport.CountryNames{}), vpn
}

func TestConnectFindsTheCountry(t *testing.T) {
	for _, c := range []struct{ input, listed, want string }{
		{"Germany", "de", "connect de"},
		{"germany", "de", "connect de"},
		{"  GERMANY\t", "de", "connect de"},
		{"de", "de", "connect de"},
		{" DE ", "de", "connect de"},
		{"gb", "uk", "connect uk"},
		{"uk", "gb", "connect gb"},
		{"United Kingdom", "uk", "connect uk"},
		{"xx", "xx", "connect xx"},
	} {
		s, vpn := newService("nl", c.listed)
		got, err := s.Connect(t.Context(), c.input, "")
		if err != nil {
			t.Errorf("%q: %v", c.input, err)
			continue
		}
		if !slices.Equal(vpn.Changes(), []string{c.want}) {
			t.Errorf("%q: sent %q, want %q", c.input, vpn.Changes(), c.want)
		}
		if got.Outcome != domain.OutcomeCompleted || got.Connection.Country.Name == "" {
			t.Errorf("%q: got %+v", c.input, got)
		}
	}
}

func TestConnectToServer(t *testing.T) {
	s, vpn := newService("de")
	if _, err := s.Connect(t.Context(), "", " de1.nordvpn.com "); err != nil {
		t.Fatal(err)
	}
	if got := vpn.Changes(); !slices.Equal(got, []string{"connect de1.nordvpn.com"}) {
		t.Errorf("sent %q", got)
	}
}

func TestConnectNeedsExactlyOne(t *testing.T) {
	s, vpn := newService("de")
	for _, in := range [][2]string{{"", ""}, {" ", ""}, {"de", "de1.nordvpn.com"}} {
		if _, err := s.Connect(t.Context(), in[0], in[1]); !errors.Is(err, domain.ErrExactlyOneRequired) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if len(vpn.Changes()) != 0 {
		t.Errorf("sent %q", vpn.Changes())
	}
}

func TestCountryOutsideTheSelectionChangesNothing(t *testing.T) {
	s, vpn := newService("de", "nl")
	for name, call := range map[string]func() error{
		"connect":   func() error { _, err := s.Connect(t.Context(), "Narnia", ""); return err },
		"countries": func() error { _, err := s.ChangeCountry(t.Context(), []string{"de", "Narnia"}, nil); return err },
		"exclude":   func() error { _, err := s.ChangeCountry(t.Context(), nil, []string{"nl", "Narnia"}); return err },
		"servers":   func() error { _, err := s.ListServers(t.Context(), "Narnia"); return err },
	} {
		err := call()
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, want := range []string{`"Narnia"`, "Germany (de)", "Netherlands (nl)"} {
			if !strings.Contains(domain.SafeText(err), want) {
				t.Errorf("%s: %q does not mention %s", name, err, want)
			}
		}
	}
	for _, blank := range []string{"", "  "} {
		if _, err := s.ChangeCountry(t.Context(), nil, []string{blank}); err == nil {
			t.Errorf("a blank exclusion was ignored")
		}
	}
	if len(vpn.Changes()) != 0 {
		t.Errorf("sent %q", vpn.Changes())
	}
}

func TestChangeCountry(t *testing.T) {
	for _, c := range []struct {
		countries, exclude []string
		want               string
	}{
		{nil, nil, "rotate [] []"},
		{[]string{"Germany", "NL"}, []string{"gb"}, "rotate [de nl] [uk gb]"},
	} {
		s, vpn := newService("de", "nl", "uk", "gb")
		got, err := s.ChangeCountry(t.Context(), c.countries, c.exclude)
		if err != nil {
			t.Fatal(err)
		}
		// The order of the codes does not matter, so compare the excluded ones sorted.
		if sent := strings.Replace(vpn.Changes()[0], "[gb uk]", "[uk gb]", 1); sent != c.want {
			t.Errorf("sent %q, want %q", sent, c.want)
		}
		if got.Connection.PreviousCountry.Name != "Germany" || got.Connection.Country.Name != "Netherlands" {
			t.Errorf("got %+v", got)
		}
	}
}

func TestListServersSortsAndLimits(t *testing.T) {
	s, vpn := newService("de")
	for i := range 150 {
		vpn.ServerNames = append(vpn.ServerNames, fmt.Sprintf("de%03d.nordvpn.com", 149-i))
	}
	got, err := s.ListServers(t.Context(), "Germany")
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 150 || len(got.Servers) != 100 || got.Servers[0] != "de000.nordvpn.com" || !slices.IsSorted(got.Servers) {
		t.Errorf("total %d, %d servers, first %s", got.Total, len(got.Servers), got.Servers[0])
	}
}

func TestSlowChange(t *testing.T) {
	for status, want := range map[domain.Status]domain.Outcome{
		domain.StatusConnecting:    domain.OutcomeInProgress,
		domain.StatusRotating:      domain.OutcomeInProgress,
		domain.StatusDisconnecting: domain.OutcomeInProgress,
		domain.StatusConnected:     domain.OutcomeUnknown,
		domain.StatusDisconnected:  domain.OutcomeUnknown,
		domain.StatusFailed:        domain.OutcomeUnknown,
	} {
		synctest.Test(t, func(t *testing.T) {
			s, vpn := newService("de")
			vpn.HangChanges, vpn.Current = true, domain.Connection{Status: status}
			start := time.Now()
			got, err := s.Connect(t.Context(), "de", "")
			if err != nil || got.Outcome != want || got.Connection.Status != status {
				t.Errorf("%s: got %+v, %v", status, got, err)
			}
			if waited := time.Since(start); waited != 45*time.Second {
				t.Errorf("%s: waited %v", status, waited)
			}
			if n := len(vpn.Changes()); n != 1 {
				t.Errorf("%s: sent %d times", status, n)
			}
		})
	}
}

func TestSlowChangeAndSlowStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, vpn := newService("de")
		vpn.HangChanges, vpn.HangStatus = true, true
		start := time.Now()
		_, err := s.Disconnect(t.Context())
		if !errors.Is(err, domain.ErrOutcomeUnreadable) || domain.SafeText(err) != domain.ErrOutcomeUnreadable.Error() {
			t.Errorf("got %v", err)
		}
		if waited := time.Since(start); waited != 50*time.Second {
			t.Errorf("waited %v", waited)
		}
	})
}

func TestCancelledCallStillFinishesTheChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, vpn := newService("de")
		vpn.HangChanges, vpn.Entered = true, make(chan struct{}, 1)
		vpn.Current = domain.Connection{Status: domain.StatusRotating}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-vpn.Entered; cancel() }()
		start := time.Now()
		if got, err := s.ChangeServer(ctx); err != nil || got.Outcome != domain.OutcomeInProgress {
			t.Errorf("got %+v, %v", got, err)
		}
		if time.Since(start) != 45*time.Second {
			t.Error("the request to the API was cut off")
		}
		if _, err := s.ChangeServer(ctx); !errors.Is(err, context.Canceled) || len(vpn.Changes()) != 1 {
			t.Errorf("a call cancelled beforehand was sent: %v", err)
		}
	})
}

func TestFailedChangeTellsTheStatus(t *testing.T) {
	s, vpn := newService("de")
	vpn.ChangeErr = fmt.Errorf("internal detail: %w", domain.ErrChangeFailed)
	vpn.Current = domain.Connection{Status: domain.StatusFailed}
	_, err := s.ChangeServer(t.Context())
	if text := domain.SafeText(err); !strings.Contains(text, "the VPN connection has failed") || strings.Contains(text, "detail") {
		t.Errorf("got %q", text)
	}
	vpn.StatusErr = domain.ErrUnreachable
	_, err = s.ChangeServer(t.Context())
	if text := domain.SafeText(err); !strings.Contains(text, "cannot be read") {
		t.Errorf("got %q", text)
	}
}

func TestOtherErrorsPassThrough(t *testing.T) {
	s, vpn := newService("de")
	vpn.ChangeErr = domain.ErrUnreachable
	if _, err := s.Connect(t.Context(), "de", ""); !errors.Is(err, domain.ErrUnreachable) {
		t.Errorf("got %v", err)
	}
	vpn.Err = domain.ErrUnauthorized
	if _, err := s.Connect(t.Context(), "de", ""); !errors.Is(err, domain.ErrUnauthorized) {
		t.Errorf("got %v", err)
	}
	if domain.SafeText(errors.New("secret")) != "The MCP server had an internal error." {
		t.Error("an internal error is shown")
	}
}
