FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /vpn-mcp ./cmd/vpn-mcp

FROM alpine:3.25
COPY --from=build /vpn-mcp /usr/local/bin/vpn-mcp

# Compose replaces it with the owner of the secret files.
USER nobody
ENV VPN_MCP_LISTEN=0.0.0.0:8090
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8090/healthz"]

ENTRYPOINT ["vpn-mcp"]
