FROM golang:1.25-alpine AS build
WORKDIR /src
# "app" is the root of this repository, see compose.yaml.
COPY --from=app go.mod ./
COPY --from=app cmd cmd
COPY --from=app internal internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /nordvpn-api ./cmd/api

FROM alpine:3.25

RUN apk add --no-cache iproute2 jq nftables sing-box su-exec wireguard-tools-wg \
 && adduser -S -D -H -s /sbin/nologin proxy

COPY --from=build /nordvpn-api /usr/local/bin/nordvpn-api
COPY nord-proxy /usr/local/bin/nord-proxy

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD ["nord-proxy", "healthy"]

ENTRYPOINT ["nord-proxy"]
CMD ["run"]
