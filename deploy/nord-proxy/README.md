# NordVPN proxy in a container

A container that offers an HTTP and SOCKS5 proxy whose traffic always leaves through NordVPN. It
runs the API of this repository in WireGuard mode, next to
[sing-box](https://sing-box.sagernet.org/) and a firewall that blocks everything outside the tunnel.

| Port | Service | Access |
|---|---|---|
| 8888 | HTTP and SOCKS5 proxy | User `proxy`, with a password |
| 8080 | [Control API](../../README.md#api) | Bearer token |

Without a working tunnel, the proxy stops. It never falls back to the normal connection.

## Files

| File | Purpose |
|---|---|
| `compose.yaml`, `Dockerfile` | The container. The build also uses the root of this repository |
| `nord-proxy` | Startup script: raises the firewall and runs the API and the proxy |
| `config/api.json` | [Settings of the API](../../README.md#configuration) |
| `.env.example` | Settings of each machine. Copy it to `.env` |
| `get-key` | Gets the WireGuard key of your NordVPN account |
| `refresh-servers` | Downloads the addresses and keys of the servers to `config/servers.txt` |
| `nordvpn-servers/` | Your list of servers, as NordVPN profiles |
| `monit/` | Optional health check for Monit |

`.env`, `config/servers.txt` and the contents of `secrets/` and `nordvpn-servers/` are not in the
repository.

## Requirements

- 64-bit Linux with WireGuard in the kernel. Only ARM has been tested.
- Docker Engine with Compose 2.17 or later and the Buildx plugin. Docker Desktop and rootless Docker
  do not work, because they hide the address of each client.
- `python3` and `openssl`.

## Install

Run everything in this folder.

**1. Settings of the machine.** Set its address and the networks that may connect:

```bash
cp .env.example .env
```

**2. Secrets.** `get-key` asks for an access token of your NordVPN account, which is not shown or
saved. Do not use `sudo`:

```bash
(umask 077; openssl rand -hex 16 > secrets/proxy_password; openssl rand -hex 32 > secrets/api_token) && ./get-key
```

**3. Servers.** Copy the NordVPN profiles of the servers you want to use to `nordvpn-servers/`. Only
the file names are read, such as `de1234.nordvpn.com.udp.ovpn`. To allow every server, delete the
`nordvpn-servers` line of `compose.yaml` instead. Then download their keys:

```bash
./refresh-servers
```

**4. Start.** Expect `msg=connected` in the log:

```bash
docker compose up -d --build && sleep 15 && docker logs nord-proxy
```

**5. Test from another device.** The address must be one of NordVPN:

```bash
curl -x "http://proxy:PASSWORD@ADDRESS:8888" https://api.ipify.org
```

The machine that runs the container may not be able to use its own proxy. With `userland-proxy: false`,
Docker replaces the origin of local connections and the container refuses them.

## Maintain

| Task | Command |
|---|---|
| Apply a change in `config/`, `nordvpn-servers/` or `secrets/` | `docker compose restart` |
| Apply a change in `.env` or `compose.yaml` | `docker compose up -d` |
| Apply a change in `nord-proxy`, the `Dockerfile` or the API | `docker compose up -d --build` |
| Security updates, monthly | `docker compose build --pull --no-cache && docker compose up -d` |
| New server keys, monthly | `./refresh-servers && docker compose restart` |

A restart returns to the country in `auto_connect_country`.

## Security

- Both ports use plain HTTP. Use them only on a network you trust, and never forward them in the
  router.
- Docker publishes ports ahead of most host firewalls. The filter that applies is `LAN_SUBNET`,
  inside the container.
- `LAN_SUBNET` accepts several networks. If the machine is also a VPN server, add the network of its
  clients, because they arrive with their own address.

## Monit

`monit/nord-proxy-health` succeeds while the container is healthy, and `monit/nord-proxy.conf` is an
example that uses it. Change its paths and the `exec` commands to your own. A tunnel that was
disconnected through the API counts as healthy.
