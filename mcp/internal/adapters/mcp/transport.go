package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"log/slog"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// NewHTTPHandler serves the protocol at /mcp, for clients that send the token, and
// a health check at /healthz, for everyone.
func NewHTTPHandler(server *sdk.Server, token string, log *slog.Logger) http.Handler {
	protocol := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return server },
		&sdk.StreamableHTTPOptions{Stateless: true, Logger: forSDK(log)})

	mux := http.NewServeMux()
	mux.Handle("/mcp", requireToken(token, log)(http.NewCrossOriginProtection().Handler(protocol)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}

func requireToken(token string, log *slog.Logger) func(http.Handler) http.Handler {
	want := sha256.Sum256([]byte(token))
	verify := func(_ context.Context, got string, r *http.Request) (*auth.TokenInfo, error) {
		// Hashing first makes the comparison independent of the token length.
		hash := sha256.Sum256([]byte(got))
		if subtle.ConstantTimeCompare(hash[:], want[:]) != 1 {
			log.Warn("rejected a request with a wrong token", "client", r.RemoteAddr)
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{}, nil
	}
	// The token is a fixed secret, without an expiry date.
	return auth.RequireBearerToken(verify, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})
}

// ServeStdio serves one client over standard input and output until it leaves or
// ctx ends.
func ServeStdio(ctx context.Context, server *sdk.Server) error {
	return server.Run(ctx, &sdk.StdioTransport{})
}
