# AI Firewall — Makefile
# All targets are phony; this is a thin wrapper around the Go toolchain.

GO          ?= go
PKG         := ./...
BIN_DIR     := bin
DAEMON      := aifw
ADMIN       := aifw-admin
LDFLAGS     := -s -w -X github.com/aifw/aifw/internal/version.Version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
WCF_CLIENT_VER   := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
WCF_CLIENT_FLAGS := -s -w -X main.version=$(WCF_CLIENT_VER)

.PHONY: all build daemon admin wcf wcf-all wcf-client wcf-client-msi wcf-client-macos wcf-client-linux \
        test test-race vet fmt fmtcheck lint cover clean tidy \
        help dev-up-standalone dev-up-nginx dev-down demo-up demo-build

help: ## Print this help listing all documented targets
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

all: fmtcheck vet test build ## Format-check, vet, test, and build both binaries

build: daemon admin ## Build aifw and aifw-admin into $(BIN_DIR)/

daemon: ## Build the aifw daemon
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(DAEMON) ./cmd/aifw

admin: ## Build the aifw-admin CLI
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(ADMIN) ./cmd/aifw-admin

test: ## Run the unit test suite
	$(GO) test -count=1 $(PKG)

test-race: ## Run the unit test suite with the race detector
	$(GO) test -race -count=1 $(PKG)

vet: ## Run `go vet` across all packages
	$(GO) vet $(PKG)

fmt: ## Run `go fmt` across all packages
	$(GO) fmt $(PKG)

fmtcheck: ## Fail if any .go file needs gofmt
	@out="$$(gofmt -l $$(find . -type f -name '*.go' -not -path './vendor/*'))"; \
	if [ -n "$$out" ]; then echo "gofmt issues:"; echo "$$out"; exit 1; fi

cover: ## Run tests with coverage and print the summary line
	$(GO) test -coverprofile=coverage.out $(PKG)
	$(GO) tool cover -func=coverage.out | tail -1

clean: ## Remove build artifacts and coverage output
	rm -rf $(BIN_DIR) coverage.out coverage.html

tidy: ## Run `go mod tidy`
	$(GO) mod tidy

# ---- Deployment / compose helpers (Slice 5.1) -------------------------------
# These targets shell out to `docker compose`; they assume the operator has
# a working Docker + compose v2 install. They do NOT run in CI.

dev-up-standalone: ## Bring up the aifw + postgres compose stack
	docker compose -f deployments/compose/standalone/docker-compose.yaml up -d --build

dev-up-nginx: ## Bring up the nginx + aifw + postgres compose stack
	docker compose -f deployments/compose/with-nginx/docker-compose.yaml up -d --build

dev-down: ## Tear down any running compose stack (safe to run multiple times)
	-docker compose -f deployments/compose/standalone/docker-compose.yaml down -v
	-docker compose -f deployments/compose/with-nginx/docker-compose.yaml down -v

# ---- Sales demo (Slice 6) ---------------------------------------------------

demo-build: ## Build the Acme Fintech sales demo binary
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/aifw-demo ./cmd/aifw-demo

demo-up: demo-build ## Start the Acme Fintech demo (opens http://localhost:8081)
	@echo "Starting AI Firewall demo — open http://localhost:8081"
	./$(BIN_DIR)/aifw-demo

# ---- wcf management CLI (Phase 1) -----------------------------------------

wcf: ## Build the wcf CLI for the current platform
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/wcf ./cmd/wcf

wcf-all: ## Cross-compile wcf CLI for macOS (arm64/amd64) and Linux (amd64/arm64)
	@mkdir -p $(BIN_DIR)
	GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/wcf-darwin-arm64  ./cmd/wcf
	GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/wcf-darwin-amd64  ./cmd/wcf
	GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/wcf-linux-amd64   ./cmd/wcf
	GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/wcf-linux-arm64   ./cmd/wcf
	@echo "Built: $$(ls -1 $(BIN_DIR)/wcf-*)"

# ---- WCF Client (desktop agent) -------------------------------------------

wcf-client: ## Build the WCF Client for Windows (cross-compile, GUI subsystem)
	@mkdir -p $(BIN_DIR)
	GOOS=windows GOARCH=amd64 $(GO) build -trimpath \
	  -ldflags "$(WCF_CLIENT_FLAGS) -H windowsgui" \
	  -o $(BIN_DIR)/wcf-client.exe ./cmd/wcf-client

wcf-client-msi: wcf-client ## Build the WCF Client MSI installer (requires: brew install msitools)
	wixl -D Version=$(shell echo "$(WCF_CLIENT_VER)" | sed 's/^v//;s/-.*//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$$' || echo "1.0.0") \
	  -o $(BIN_DIR)/wcf-client.msi deployments/msi/wcf-client.wxs
	@echo "Built: $(BIN_DIR)/wcf-client.msi"

wcf-client-macos: ## Build the WCF Client universal binary for macOS (requires macOS host)
	@mkdir -p $(BIN_DIR)
	GOARCH=arm64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-darwin-arm64 ./cmd/wcf-client
	GOARCH=amd64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-darwin-amd64 ./cmd/wcf-client
	lipo -create -output $(BIN_DIR)/wcf-client-macos $(BIN_DIR)/wcf-client-darwin-arm64 $(BIN_DIR)/wcf-client-darwin-amd64
	@rm -f $(BIN_DIR)/wcf-client-darwin-arm64 $(BIN_DIR)/wcf-client-darwin-amd64
	@echo "Built: $(BIN_DIR)/wcf-client-macos (universal)"

wcf-client-linux: ## Build the WCF Client for Linux (amd64 + arm64)
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-linux-amd64 ./cmd/wcf-client
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-linux-arm64 ./cmd/wcf-client
	@echo "Built: $(BIN_DIR)/wcf-client-linux-amd64 $(BIN_DIR)/wcf-client-linux-arm64"
