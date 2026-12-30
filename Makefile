BINARY := bin/nordvpn-api

.PHONY: all test race vet check build build-pi clean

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

clean:
	rm -rf bin
