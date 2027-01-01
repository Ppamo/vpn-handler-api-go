package application

import (
	"context"
	"errors"

	"github.com/Ppamo/vpn-handler-api-go/mcp/internal/domain"
)

// change sends one change, exactly once, and waits a limited time for its reply.
// Without a reply, the current status tells what can be known.
func (s *Service) change(ctx context.Context, send func(context.Context) (domain.Connection, error)) (domain.Change, error) {
	if err := ctx.Err(); err != nil {
		return domain.Change{}, err
	}
	// From here on, a client that cancels must not cut off the request halfway.
	ctx = context.WithoutCancel(ctx)

	conn, err := s.send(ctx, send)
	switch {
	case err == nil:
		return domain.Change{Outcome: domain.OutcomeCompleted, Connection: s.named(conn)}, nil
	case errors.Is(err, domain.ErrNoReply):
		current, statusErr := s.Status(ctx)
		if statusErr != nil {
			return domain.Change{}, errors.Join(domain.ErrOutcomeUnreadable, err, statusErr)
		}
		outcome := domain.OutcomeUnknown
		if current.Status.Changing() {
			outcome = domain.OutcomeInProgress
		}
		return domain.Change{Outcome: outcome, Connection: current}, nil
	case errors.Is(err, domain.ErrChangeFailed):
		current, statusErr := s.Status(ctx)
		if statusErr != nil {
			return domain.Change{}, errors.Join(domain.ChangeFailed(nil), err, statusErr)
		}
		return domain.Change{}, errors.Join(domain.ChangeFailed(&current), err)
	default:
		return domain.Change{}, err
	}
}

func (s *Service) send(ctx context.Context, send func(context.Context) (domain.Connection, error)) (domain.Connection, error) {
	ctx, cancel := context.WithTimeout(ctx, s.ChangeWait)
	defer cancel()
	return send(ctx)
}
