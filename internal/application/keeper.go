package application

import (
	"context"
	"errors"
	"time"

	"github.com/Ppamo/vpn-handler-api-go/internal/domain"
)

const (
	keepPoll     = time.Second
	keepRetryMin = 2 * time.Second
	keepRetryMax = 30 * time.Second
)

// KeepConnected connects to country and replaces a tunnel that fails with
// another server of the same country, until Shutdown. A connection change
// through the API moves it to the new country, even when that change failed, so
// traffic never leaves from a country that nobody asked for. Disconnect pauses it
// until the next connection change.
func (s *Service) KeepConnected(country string) {
	s.mu.Lock()
	s.keep.enabled, s.keep.country = true, country
	s.mu.Unlock()

	retry := keepRetryMin
	delay := time.Duration(0)
	for {
		select {
		case <-s.base.Done():
			return
		case <-time.After(delay):
		}
		switch err := s.restore(); {
		case err == nil:
			delay, retry = keepPoll, keepRetryMin
		case errors.Is(err, domain.ErrBusy):
			delay = keepPoll
		default:
			delay, retry = retry, min(2*retry, keepRetryMax)
		}
	}
}

// restore connects again if there should be a tunnel and there is none.
func (s *Service) restore() error {
	ctx, cancel := context.WithCancel(s.base)
	defer cancel()
	country, last, err := s.beginAutomatic(cancel)
	if err != nil {
		return err
	}
	defer s.endAutomatic()

	current, err := s.vpn.Status(context.Background())
	if err != nil {
		return err
	}
	if country == "" || current.Status == domain.StatusConnected {
		return nil
	}
	servers, err := s.inventory.Servers(country)
	if err != nil {
		return err
	}
	if others := without(servers, last); len(others) > 0 {
		servers = others
	}
	server, err := s.policy.Select(domain.Connection{}, servers, domain.RotationFilters{})
	if err != nil {
		return err
	}
	_, err = s.replace(ctx, server, "")
	return err
}

// beginAutomatic claims the mutation slot for an automatic attempt and, in the
// same step, publishes how to abort it. A caller that finds the slot taken can
// therefore always tell an automatic attempt from the change of another caller.
func (s *Service) beginAutomatic(abort context.CancelFunc) (country, last string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.base.Err() != nil {
		return "", "", domain.ErrShuttingDown
	}
	if !s.mutation.TryLock() {
		return "", "", domain.ErrBusy
	}
	s.keep.abort = abort
	return s.keep.country, s.keep.lastServer, nil
}

// endAutomatic releases the slot together with its abort handle.
func (s *Service) endAutomatic() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keep.abort = nil
	s.mutation.Unlock()
}
