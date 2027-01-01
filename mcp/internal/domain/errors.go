package domain

import (
	"errors"
	"fmt"
	"strings"
)

// Error has a text that is safe to show to the model: it never includes tokens,
// addresses of the API or internal details. Adapters wrap it with such details,
// which are only logged.
type Error struct{ text string }

func (e *Error) Error() string { return e.text }

// Errors that the control API answers with.
var (
	ErrUnauthorized       = &Error{"The control API does not accept the API token of the MCP server. Someone has to check the configuration of the MCP server."}
	ErrUnknownCountry     = &Error{"The country is not in the selection. Use vpn_list_countries to see the available ones."}
	ErrUnknownServer      = &Error{"The server is not in the selection. Use vpn_list_servers to see the available ones."}
	ErrNoAlternative      = &Error{"There is no other country or server to move to. The connection did not change."}
	ErrNotConnected       = &Error{"There is no connection. Use vpn_connect to make one."}
	ErrOperationRunning   = &Error{"Another change is running. Check vpn_status before trying again."}
	ErrShuttingDown       = &Error{"The control API is stopping. The connection was not changed by this request."}
	ErrServerUnusable     = &Error{"That server cannot be used. The connection did not change."}
	ErrChangeFailed       = &Error{"The change failed."}
	errNoSafeText         = &Error{"The MCP server had an internal error."}
	ErrExactlyOneRequired = &Error{"Provide exactly one of country or server. Nothing changed."}
)

// Errors about reaching the control API.
var (
	// ErrUnreachable means that the request was not sent.
	ErrUnreachable = &Error{"The control API of the VPN cannot be reached, so nothing was sent to it."}
	// ErrNoReply means that the request may have been received, but its reply was
	// lost or did not arrive in time.
	ErrNoReply = &Error{"The control API of the VPN did not reply."}
	// ErrOutcomeUnreadable means ErrNoReply for a change, and no status either.
	ErrOutcomeUnreadable = &Error{"The change was sent, but its result is unknown and the status of the VPN cannot be read. Check vpn_status before trying again."}
)

// InvalidInput reports input that the control API refused, with its message.
func InvalidInput(message string) *Error {
	if message == "" {
		return &Error{"The input is not valid."}
	}
	return &Error{"The input is not valid: " + message}
}

// UnexpectedAnswer reports an answer that is not part of the API's contract.
func UnexpectedAnswer(httpStatus int) *Error {
	return &Error{fmt.Sprintf("The control API gave an unexpected answer (HTTP status %d).", httpStatus)}
}

// CountryNotAvailable names the countries that can be used instead of input.
func CountryNotAvailable(input string, available []CountryServers) *Error {
	names := make([]string, 0, len(available))
	for _, c := range available {
		names = append(names, c.String())
	}
	list := "none"
	if len(names) > 0 {
		list = strings.Join(names, ", ")
	}
	return &Error{fmt.Sprintf("%q is not in the selection, and nothing changed. Available countries: %s.", input, list)}
}

// ChangeFailed reports a failed change with the current connection, or nil if it
// could not be read.
func ChangeFailed(current *Connection) *Error {
	now := "the status of the VPN cannot be read"
	if current != nil {
		now = current.String()
	}
	return &Error{"The change failed. Now " + now + ". The API may reconnect by itself, so check vpn_status before trying again."}
}

// SafeText returns the part of err that may be shown to the model.
func SafeText(err error) string {
	var safe *Error
	if errors.As(err, &safe) {
		return safe.Error()
	}
	return errNoSafeText.Error()
}
