BINARY := bin/nordvpn-api
MCP_BINARY := bin/vpn-mcp

.PHONY: all test race vet check build build-pi mcp-check mcp-build mcp-build-giger clean

all: check build-pi

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...
	GOOS=linux GOARCH=arm GOARM=6 go vet ./...

check: vet race

# Native build, for local development only.
build:
	mkdir -p bin
	go build -trimpath -o $(BINARY)-dev ./cmd/api

# Static ARMv6 build for the Raspberry Pi Zero v1.
build-pi:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 \
		go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/api

# The MCP server is a module of its own, in mcp/.
mcp-check:
	cd mcp && go vet ./... && go test -race ./...

# For this machine, such as the Mac with Claude Desktop.
mcp-build:
	mkdir -p bin
	cd mcp && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../$(MCP_BINARY) ./cmd/vpn-mcp

# Static 64-bit ARM build for giger, the Raspberry Pi 4.
mcp-build-giger:
	mkdir -p bin
	cd mcp && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
		go build -trimpath -ldflags="-s -w" -o ../$(MCP_BINARY)-linux-arm64 ./cmd/vpn-mcp

clean:
	rm -rf bin
