package application

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
	"github.com/Ppamo/vpn-handler-api-go/internal/testsupport"
)

func status(s *Service) domain.Connection { c, _ := s.Status(context.Background()); return c }

// sleep advances the bubble's clock and lets the work due at that instant finish.
// Without the wait, the test would run at the same time as a poll of KeepConnected.
func sleep(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestKeepConnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, vpn := newService()
		go s.KeepConnected("de")
		defer s.Shutdown()
		synctest.Wait()
		first := status(s)
		if first.Status != domain.StatusConnected || first.Country != "de" {
			t.Fatalf("no automatic connection: %+v", first)
		}

		vpn.Fail()
		sleep(2 * keepPoll)
		if c := status(s); c.Country != "de" || c.Server == first.Server {
			t.Errorf("must use another server of the same country: %+v", c)
		}

		if _, err := s.ConnectCountry("jp"); err != nil {
			t.Fatal(err)
		}
		vpn.Fail()
		sleep(2 * keepPoll)
		if c := status(s); c.Server != "jp1.nordvpn.com" {
			t.Errorf("must follow the requested country, even with a single server: %+v", c)
		}

		if err := s.Disconnect(); err != nil {
			t.Fatal(err)
		}
		sleep(time.Hour)
		if c := status(s); c.Status != domain.StatusDisconnected {
			t.Errorf("an explicit disconnect must last: %+v", c)
		}
		if _, err := s.ConnectCountry("nl"); err != nil {
			t.Fatal(err)
		}
		vpn.Fail()
		sleep(2 * keepPoll)
		if c := status(s); c.Country != "nl" || c.Status != domain.StatusConnected {
			t.Errorf("a new connection must be kept again: %+v", c)
		}
	})
}

func TestCallersInterruptAutomaticAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, vpn := newService()
		vpn.Entered, vpn.Release = make(chan struct{}, 9), make(chan struct{})
		go s.KeepConnected("de")
		synctest.Wait()
		if c := status(s); c.Status != domain.StatusConnecting {
			t.Fatalf("the automatic attempt is not running: %+v", c)
		}

		done := make(chan error, 1)
		go func() { _, err := s.ConnectCountry("jp"); done <- err }()
		synctest.Wait()
		if c := status(s); c.Country != "jp" {
			t.Errorf("the caller did not take over: %+v", c)
		}
		if err := s.Disconnect(); !errors.Is(err, domain.ErrBusy) {
			t.Errorf("a caller's own change must not be interrupted: %v", err)
		}
		close(vpn.Release)
		if err := <-done; err != nil {
			t.Error(err)
		}

		vpn.Release = make(chan struct{})
		vpn.Fail()
		sleep(2 * keepPoll)
		if err := s.Disconnect(); err != nil {
			t.Error(err)
		}
		sleep(time.Hour)
		if c := status(s); c.Status != domain.StatusDisconnected {
			t.Errorf("got %+v", c)
		}
		s.Shutdown()
	})
}

func TestKeepConnectedBacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, vpn := newService()
		vpn.ConnectErr = domain.ErrTimeout
		go s.KeepConnected("de")
		sleep(10 * time.Minute)
		if n := len(vpn.Connects); n < 15 || n > 30 {
			t.Errorf("%d attempts in ten minutes", n)
		}
		if err := s.Shutdown(); err != nil {
			t.Error(err)
		}
	})
}

func TestNothingReconnectsByDefault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vpn := &testsupport.VPN{}
		s := NewService(vpn, testsupport.Servers, UniformPolicy{})
		if _, err := s.ConnectCountry("de"); err != nil {
			t.Fatal(err)
		}
		vpn.Fail()
		time.Sleep(time.Hour)
		if len(vpn.Connects) != 1 || status(s).Status != domain.StatusFailed {
			t.Errorf("reconnected by itself: %v", vpn.Connects)
		}
	})
}

// An automatic attempt holds the change slot for a moment every second, also when
// there is nothing to do. A request that arrives then must wait for it, not fail.
func TestAutomaticAttemptsNeverRefuseCallers(t *testing.T) {
	s, _ := newService()
	s.keep.enabled, s.keep.country = true, "de"
	if _, err := s.ConnectCountry("de"); err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				_ = s.restore()
			}
		}
	}()
	refused := 0
	for range 20000 {
		if _, err := s.Reconnect(); errors.Is(err, domain.ErrBusy) {
			refused++
		} else if err != nil {
			t.Errorf("unexpected error: %v", err)
			break
		}
	}
	close(stop)
	<-stopped
	if refused > 0 {
		t.Errorf("%d requests were refused although no other request was running", refused)
	}
}
