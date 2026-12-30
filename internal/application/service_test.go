package application

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
	"github.com/Ppamo/vpn-handler-api-go/internal/testsupport"
)

func newService() (*Service, *testsupport.VPN) {
	vpn := &testsupport.VPN{}
	return NewService(vpn, testsupport.Servers, UniformPolicy{}), vpn
}

func TestRotateExcludesCurrentCountryAndReportsIt(t *testing.T) {
	s, _ := newService()
	if _, err := s.ConnectServer("de1.nordvpn.com"); err != nil {
		t.Fatal(err)
	}
	previous := "de"
	for range 50 {
		conn, err := s.Rotate(domain.RotationFilters{})
		if err != nil {
			t.Fatal(err)
		}
		if conn.Country == previous || conn.PreviousCountry != previous {
			t.Fatalf("rotated from %s to %+v", previous, conn)
		}
		previous = conn.Country
	}
	conn, err := s.ConnectServer("jp1.nordvpn.com")
	if err != nil || conn.PreviousCountry != "" {
		t.Fatalf("connect must not report a previous country: %+v, %v", conn, err)
	}
}

func TestRotateWhenDisconnectedAllowsAnyCountry(t *testing.T) {
	s, _ := newService()
	conn, err := s.Rotate(domain.RotationFilters{Include: []string{"de"}})
	if err != nil || conn.Country != "de" || conn.PreviousCountry != "" {
		t.Fatalf("got %+v, %v", conn, err)
	}
}

func TestReconnectKeepsCountryAndChangesServer(t *testing.T) {
	s, _ := newService()
	if _, err := s.Reconnect(); !errors.Is(err, domain.ErrNotConnected) {
		t.Fatalf("got %v", err)
	}
	if _, err := s.ConnectServer("de1.nordvpn.com"); err != nil {
		t.Fatal(err)
	}
	conn, err := s.Reconnect()
	if err != nil || conn.Server != "de2.nordvpn.com" {
		t.Fatalf("got %+v, %v", conn, err)
	}
}

func TestFailuresBeforeTeardownPreserveTunnel(t *testing.T) {
	s, vpn := newService()
	if _, err := s.ConnectServer("jp1.nordvpn.com"); err != nil {
		t.Fatal(err)
	}
	check := func(name string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", name, err, want)
		}
		conn, _ := s.Status(context.Background())
		if conn.Server != "jp1.nordvpn.com" || conn.Status != domain.StatusConnected || len(vpn.Connects) != 1 {
			t.Errorf("%s: tunnel was disturbed: %+v", name, conn)
		}
	}
	_, err := s.Reconnect()
	check("reconnect without alternative", err, domain.ErrNoAlternativeServer)
	_, err = s.Rotate(domain.RotationFilters{Include: []string{"jp"}})
	check("rotate without alternative", err, domain.ErrNoAlternativeCountry)
	_, err = s.ConnectCountry("zz")
	check("unknown country", err, domain.ErrUnknownCountry)
	_, err = s.ConnectServer("../../etc/passwd")
	check("unknown server", err, domain.ErrUnknownServer)
	vpn.ValidateErr = domain.ErrInvalidProfile
	_, err = s.ConnectCountry("de")
	check("invalid profile", err, domain.ErrInvalidProfile)
}

func TestConcurrentMutationsAreRejectedWhileStatusWorks(t *testing.T) {
	s, vpn := newService()
	vpn.Entered, vpn.Release = make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() { _, err := s.ConnectCountry("de"); done <- err }()
	<-vpn.Entered

	if _, err := s.Rotate(domain.RotationFilters{}); !errors.Is(err, domain.ErrBusy) {
		t.Errorf("rotate: %v", err)
	}
	if err := s.Disconnect(); !errors.Is(err, domain.ErrBusy) {
		t.Errorf("disconnect: %v", err)
	}
	if conn, err := s.Status(context.Background()); err != nil || conn.Status != domain.StatusConnecting {
		t.Errorf("status: %+v, %v", conn, err)
	}
	close(vpn.Release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestShutdownAbortsMutationAndRejectsNewOnes(t *testing.T) {
	s, vpn := newService()
	vpn.Entered, vpn.Release = make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() { _, err := s.ConnectCountry("de"); done <- err }()
	<-vpn.Entered
	stopped := make(chan error)
	go func() { stopped <- s.Shutdown() }()
	if err := <-done; !errors.Is(err, domain.ErrConnectionFailed) {
		t.Errorf("in-flight connect: %v", err)
	}
	if err := <-stopped; err != nil || vpn.Disconnects != 1 {
		t.Errorf("shutdown: %v, %d disconnects", err, vpn.Disconnects)
	}
	if _, err := s.ConnectCountry("de"); !errors.Is(err, domain.ErrShuttingDown) {
		t.Errorf("connect after shutdown: %v", err)
	}
}

func TestPolicyFilters(t *testing.T) {
	for name, tc := range map[string]struct {
		filters domain.RotationFilters
		want    []string // possible countries when leaving de
	}{
		"none":           {domain.RotationFilters{}, []string{"jp", "nl"}},
		"include":        {domain.RotationFilters{Include: []string{"de", "nl"}}, []string{"nl"}},
		"exclude":        {domain.RotationFilters{Exclude: []string{"nl"}}, []string{"jp"}},
		"exclusion wins": {domain.RotationFilters{Include: []string{"jp", "nl"}, Exclude: []string{"nl"}}, []string{"jp"}},
		"nothing left":   {domain.RotationFilters{Exclude: []string{"jp", "nl"}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			current := domain.Connection{Status: domain.StatusConnected, Country: "de"}
			var got []string
			for range 200 {
				s, err := UniformPolicy{}.Select(current, testsupport.Servers, tc.filters)
				if err != nil {
					if !errors.Is(err, domain.ErrNoAlternativeCountry) {
						t.Fatal(err)
					}
					break
				}
				if !slices.Contains(got, s.Country) {
					got = append(got, s.Country)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPolicyIsUniformByCountryThenServer(t *testing.T) {
	var servers []domain.Server
	for range 90 {
		servers = append(servers, domain.Server{Country: "de", Name: "de"})
	}
	servers = append(servers, domain.Server{Country: "nl", Name: "nl"})
	count := 0
	for range 4000 {
		s, err := UniformPolicy{}.Select(domain.Connection{}, servers, domain.RotationFilters{})
		if err != nil {
			t.Fatal(err)
		}
		if s.Country == "nl" {
			count++
		}
	}
	// Expected 2000, standard deviation about 32.
	if count < 1700 || count > 2300 {
		t.Errorf("nl chosen %d of 4000 times", count)
	}
}
