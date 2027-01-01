# MCP server for the VPN

`vpn-mcp` gives AI assistants seven tools to control the VPN through the
[control API](../README.md#api). It speaks Streamable HTTP and stdio, and it never downloads anything
from NordVPN.

| Tool | Input | What it does |
|---|---|---|
| `vpn_status` | | Shows the connection |
| `vpn_list_countries` | | Lists the countries of the selection |
| `vpn_list_servers` | `country` | Lists up to 100 servers of a country |
| `vpn_connect` | `country` or `server` | Connects to a country or to one exact server |
| `vpn_change_country` | Optional lists `countries` and `exclude` | Moves to a different country |
| `vpn_change_server` | | Moves to another server of the same country |
| `vpn_disconnect` | | Disconnects. The proxy stops carrying traffic until the next connection |

- Countries can be given by code or by English name. `uk` and `gb` are the same country.
- Each change breaks the connections that are open through the VPN.
- The `outcome` of a change is `completed`, `in_progress` if it takes more than 45 seconds, or
  `unknown` if the reply of the API was lost. A change is never sent twice. One that failed is an error.

## Install on the server

It runs in its own container next to the proxy: see
[the installation of nord-proxy](../deploy/nord-proxy/README.md#install).

## Clients

Replace `GIGER` with the address of the server and `TOKEN` with the contents of `secrets/mcp_token`.

**Claude Code**

```bash
claude mcp add --transport http vpn http://GIGER:8090/mcp --header "Authorization: Bearer TOKEN"
```

**Codex**, in `~/.codex/config.toml`, with the token in the environment variable `VPN_MCP_TOKEN`:

```toml
[mcp_servers.vpn]
url = "http://GIGER:8090/mcp"
bearer_token_env_var = "VPN_MCP_TOKEN"
# A change can take 45 seconds, and reading the status after it 5 more.
tool_timeout_sec = 90
```

**Open WebUI**: in Admin Settings, Integrations, add a server of type MCP (Streamable HTTP) with the
address `http://GIGER:8090/mcp`, authentication Bearer and the token. The model must support tool calls.
If Open WebUI uses a proxy, such as the one of this repository, add `GIGER` to its `no_proxy`: the proxy
refuses private addresses.

**Claude Desktop** runs a copy of the program on the Mac, which talks to the API directly. Build it with
`make mcp-build` in the root of the repository. Save the contents of `secrets/api_token`, which is not
the token above, in a file that only you can read. Then add this to
`~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "vpn": {
      "command": "/Users/YOU/bin/vpn-mcp",
      "env": {
        "VPN_MCP_TRANSPORT": "stdio",
        "VPN_API_URL": "http://GIGER:8080",
        "VPN_API_TOKEN_FILE": "/Users/YOU/.config/vpn-mcp/api_token"
      }
    }
  }
}
```

The address of the Mac must be in `LAN_SUBNET`.

## Configuration

Environment variables. The program does not start if one is wrong.

| Variable | Default | Purpose |
|---|---|---|
| `VPN_API_URL` | Required | Address of the control API |
| `VPN_API_TOKEN_FILE` | Required | File with the API token |
| `VPN_MCP_TRANSPORT` | `http` | `http` or `stdio` |
| `VPN_MCP_LISTEN` | `127.0.0.1:8090` | Address for HTTP. In the container, `0.0.0.0:8090` |
| `VPN_MCP_TOKEN_FILE` | Required for HTTP | File with the token that clients send. It must differ from the API token |
| `VPN_MCP_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

The protocol is at `/mcp`. `/healthz` needs no token and only tells that the program runs. Logs go to
standard error.

## Security

- Everyone with the token can use all seven tools.
- The port uses plain HTTP. Use it only on the home network, and never forward it in the router.
- Requests from web pages of other sites are rejected.

## Develop

This is a Go module of its own, which needs Go 1.26 or newer. From the root of the repository:

```bash
make mcp-check         # vet and tests with the race detector
make mcp-build         # bin/vpn-mcp, for this machine
make mcp-build-giger   # bin/vpn-mcp-linux-arm64
```

| Package | Responsibility |
|---|---|
| `cmd/vpn-mcp` | Configuration, wiring, shutdown |
| `internal/domain` | Types, and errors that are safe to show |
| `internal/application` | One use case per tool |
| `internal/ports` | The VPN controller and the country names |
| `internal/adapters/vpnapi` | Client of the control API |
| `internal/adapters/countries` | Country names |
| `internal/adapters/mcp` | Tools, HTTP and stdio, token check |
| `internal/testsupport` | Fakes for tests |
