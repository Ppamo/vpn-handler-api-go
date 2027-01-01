# NordVPN on-demand rotation API

A small Go program that controls one NordVPN tunnel through an authenticated HTTP
API. The caller decides when to connect, change country, change server or
disconnect. By default nothing happens on its own: the program starts disconnected
and never rotates or fails over automatically.

It drives either an OpenVPN client, as on a Raspberry Pi Zero v1, or a
[WireGuard](#wireguard) interface, as in a container next to a proxy.

It uses only the Go standard library and keeps its state in memory.

**Out of scope:** proxying, forwarding, profile downloads, a kill switch, and DNS
or IPv6 leak prevention. While a tunnel is being switched, or after it fails,
traffic can leave through the default route.

## Build and test

Requires Go 1.25 or newer.

```bash
make check      # vet and tests with the race detector
make build-pi   # static ARMv6 binary at bin/nordvpn-api
```

## Install on the Pi

Prerequisites: a working network, OpenVPN, NordVPN **UDP** profiles under
`/etc/nordvpn/servers`, and `/etc/nordvpn/credentials` with the NordVPN *service*
username and password on separate lines.

From the Mac:

```bash
scp bin/nordvpn-api configs/api.example.json ppamo@vpn01.local:~/
```

On the Pi, generate the token once. Replacing it means updating every client.

```bash
sudo install -m 600 ~/api.example.json /etc/nordvpn/api.json
sudo sh -c 'set -C; umask 077; openssl rand -hex 32 > /etc/nordvpn/api.token'
sudo chown root:root /etc/nordvpn/{api.json,api.token,credentials}
sudo chmod 600 /etc/nordvpn/{api.json,api.token,credentials}
sudo chown -R root:root /etc/nordvpn/servers
sudo chmod -R go-w /etc/nordvpn/servers
```

Make sure no other controller owns `tun0`, then run in the foreground:

```bash
sudo install -m 750 ~/nordvpn-api /usr/local/bin/nordvpn-api
sudo /usr/local/bin/nordvpn-api --config /etc/nordvpn/api.json
```

Ctrl+C, SIGTERM or closing the SSH session (SIGHUP) stops the tunnel and cleans
up.

## Configuration

See [configs/api.example.json](configs/api.example.json). Omitted settings use the
values shown there. Unknown settings are rejected.

| Setting | Notes |
|---|---|
| `listen` | Loopback IP address and port |
| `allow_non_loopback` | Accepts other `listen` addresses. The API has no TLS, so use it only where something else restricts access, such as a container's port mapping |
| `vpn_type` | `openvpn` (default) or `wireguard` |
| `openvpn_binary`, `servers_directory`, `credentials_file`, `token_file`, `runtime_directory` | Absolute paths |
| `interface` | `tun` or, for WireGuard, `wg` followed by a number |
| `connection_timeout_seconds` | Launch and verification of one attempt, after the old tunnel stopped |
| `shutdown_timeout_seconds` | Grace period between SIGTERM and SIGKILL |
| `allowed_countries`, `excluded_countries` | Two-letter codes. Empty allows all. Exclusions win |
| `auto_connect_country` | Empty (default) disables it. See [Automatic connection](#automatic-connection) |
| `verify_public_ip`, `public_ip_endpoint` | Sends one HTTPS request (up to three on failure) to an external provider per connection |
| `log_level` | `debug` adds OpenVPN output and requests; `info`, `warn`, `error` |

Files must belong to root or the running user and must not be writable by others.
The credentials and token must be unreadable to others. Untrusted profiles are
skipped with a warning. Profiles are indexed at startup, so restart after changing
them.

Profile names look like `de1234.nordvpn.com.udp.ovpn`; the first two letters are the
country code. TCP profiles are ignored.

### WireGuard

See [configs/api.wireguard.example.json](configs/api.wireguard.example.json). This
mode needs root, the kernel's WireGuard support and the `ip` and `wg` tools. The
OpenVPN settings are ignored.

| Setting | Notes |
|---|---|
| `wireguard_servers_file` | One server per line: name, IPv4 address, public key |
| `wireguard_private_key_file` | The account's WireGuard key, unreadable to others |
| `wireguard_address`, `wireguard_dns` | Tunnel address, and the DNS server used through the tunnel for checks |
| `tunnel_down_command` | Program and arguments to run when a tunnel in use goes away, for example to restart a proxy so that its clients do not wait on dead connections |

A WireGuard server cannot hang up, so the tunnel is checked every 10 seconds with a
DNS request. After three failures in a row it is removed and the status becomes
`failed`. There is no child process, so the responses have no `pid`.

### Automatic connection

With `auto_connect_country` set, the program connects to that country at startup and
replaces a failed tunnel with another server of the same country, waiting up to 30
seconds between attempts. A connection change through the API moves it to the new
country, even if that change failed. An explicit disconnect lasts until the next
connection change or restart. API requests interrupt automatic attempts.

## API

Every route requires `Authorization: Bearer <token>`.

| Method | Path | Body |
|---|---|---|
| GET | `/health` | |
| GET | `/v1/status` | |
| GET | `/v1/countries` | |
| GET | `/v1/servers`, `/v1/servers?country=de` | |
| POST | `/v1/connect` | `{"country":"de"}` or `{"server":"de1234.nordvpn.com"}` |
| POST | `/v1/rotate` | Optional `{"countries":["de","nl"],"exclude":["us"]}` |
| POST | `/v1/reconnect` | Empty or `{}` |
| POST | `/v1/disconnect` | Empty or `{}` |

To call it from another machine, open an SSH tunnel:

```bash
ssh -N -L 8080:127.0.0.1:8080 ppamo@vpn01.local
```

Then, with the token in `TOKEN`:

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -d '{"exclude":["us"]}' http://127.0.0.1:8080/v1/rotate
```

`status` is one of `disconnected`, `connecting`, `rotating`, `connected`,
`disconnecting` or `failed`.

| HTTP | `error` |
|---|---|
| 400 | `invalid_request`, `invalid_country` |
| 401 | `unauthorized` |
| 404 | `unknown_country`, `unknown_server`, `not_found` |
| 405 | `method_not_allowed` |
| 409 | `operation_in_progress`, `no_alternative`, `not_connected`, `shutting_down` |
| 502 | `connection_failed`, `invalid_profile` |
| 504 | `connection_timeout` |

### Behavior worth knowing

- A selection or validation error leaves the current tunnel untouched. Once the old
  tunnel has been stopped, a failure ends in `failed` and nothing is retried.
- A connection change continues if the HTTP client disappears, because switching
  tunnels can break the caller's own session. Read `/v1/status` for the outcome.
- `connect` always builds a new tunnel, even to the server already in use.
- `connected` means that the child runs and passed verification when it connected.
  OpenVPN may later re-establish the session with the same server by itself; that is
  not visible in the status.
- Profiles with directives that run scripts, load plugins or detach the process are
  refused.

## Layout

| Package | Responsibility |
|---|---|
| `cmd/api` | Configuration, wiring, shutdown |
| `internal/domain` | Types and client-safe errors |
| `internal/application` | Use cases and the selection policy |
| `internal/ports` | VPN, inventory and policy interfaces |
| `internal/adapters/http` | Routing, authentication, validation, error mapping |
| `internal/adapters/openvpn` | Child lifecycle and tunnel verification |
| `internal/adapters/wireguard` | Server list, interface lifecycle and tunnel checks |
| `internal/adapters/network` | Interface, route, DNS and public IP checks |
| `internal/adapters/filesystem` | Trusted files and the profile inventory |
| `internal/testsupport` | Fakes for tests |
| [`mcp`](mcp/README.md) | MCP server that controls this API: a Go module of its own |

## Verification on the Pi

Automated tests use fakes in place of OpenVPN and NordVPN. Check these on the Pi,
with at least two countries and two servers in one country:

- [ ] Startup reports `disconnected` and `tun0` does not exist.
- [ ] Connecting by country and by exact server name returns a NordVPN `public_ip`.
- [ ] `rotate` changes the country and `reconnect` only the server.
- [ ] `reconnect` in a country with one server returns 409 and keeps the tunnel.
- [ ] `sudo kill <pid>` on the OpenVPN child turns the status to `failed`.
- [ ] Ctrl+C leaves no `openvpn` process, no `tun0` and no `/run/nordvpn-api`.
