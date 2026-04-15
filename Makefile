# AI Firewall — Makefile
# All targets are phony; this is a thin wrapper around the Go toolchain.

GO          ?= go
PKG         := ./...
BIN_DIR     := bin
DAEMON      := aifw
ADMIN       := aifw-admin
LDFLAGS     := -s -w -X github.com/aifw/aifw/internal/version.Version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all build daemon admin test test-race vet fmt fmtcheck lint cover clean tidy

all: fmtcheck vet test build

build: daemon admin

daemon:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(DAEMON) ./cmd/aifw

admin:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(ADMIN) ./cmd/aifw-admin

test:
	$(GO) test -count=1 $(PKG)

test-race:
	$(GO) test -race -count=1 $(PKG)

vet:
	$(GO) vet $(PKG)

fmt:
	$(GO) fmt $(PKG)

fmtcheck:
	@out="$$(gofmt -l $$(find . -type f -name '*.go' -not -path './vendor/*'))"; \
	if [ -n "$$out" ]; then echo "gofmt issues:"; echo "$$out"; exit 1; fi

cover:
	$(GO) test -coverprofile=coverage.out $(PKG)
	$(GO) tool cover -func=coverage.out | tail -1

clean:
	rm -rf $(BIN_DIR) coverage.out coverage.html

tidy:
	$(GO) mod tidy
