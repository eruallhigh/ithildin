BINARY := bin/ithildin
VERSION ?= $(shell git describe --tags --match "v*.*.*" --always --dirty 2>/dev/null || echo 1.0.0-dev)
LDFLAGS := -ldflags "-s -w -X github.com/eruallhigh/ithildin/internal/cli.Version=$(VERSION)"

.PHONY: all build test vet install clean

all: vet test build

build:
	@mkdir -p bin
	go build $(LDFLAGS) -o $(BINARY) ./cmd/ithildin

test:
	go test -race ./...

vet:
	go vet ./...

install: build
	install -m 0755 $(BINARY) $(HOME)/.local/bin/ithildin

clean:
	rm -rf bin dist
