# AI Firewall — Makefile
# All targets are phony; this is a thin wrapper around the Go toolchain.

GO          ?= go
PKG         := ./...
BIN_DIR     := bin
DAEMON      := aifw
ADMIN       := aifw-admin
LDFLAGS     := -s -w -X github.com/aifw/aifw/internal/version.Version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
WCF_CLIENT_VER   := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
WCF_CLIENT_BUILD := $(shell git rev-parse --verify HEAD 2>/dev/null || echo dev)
WCF_CLIENT_FLAGS = -s -w -X main.version=$(WCF_CLIENT_VER) -X main.buildID=$(WCF_CLIENT_BUILD)
WCF_CLIENT_PACKAGE_VERSION ?= $(shell tag=$$(git describe --tags --match 'v[0-9]*.[0-9]*.[0-9]*' --abbrev=0 2>/dev/null); if [ -n "$$tag" ]; then echo "$$tag" | sed 's/^v//'; else echo 0.0.0; fi)
WCF_CLIENT_MACOS_PACKAGE_VERSION ?= $(shell ./deployments/macos/derive-package-version.sh 2>/dev/null || printf invalid)
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)

.PHONY: all build daemon admin wcf wcf-all wcf-client wcf-client-msi wcf-client-macos wcf-client-macos-pkg wcf-client-linux \
	wcf-client-linux-packages wcf-client-linux-deb wcf-client-linux-rpm \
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
	@out="$$(git ls-files -z '*.go' | xargs -0 -r gofmt -l)"; \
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

demo-build: ## Build the Meridian Regional Bank sales demo binary
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/aifw-demo ./cmd/aifw-demo

demo-up: demo-build ## Start the Meridian demo (opens http://localhost:8081)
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

wcf-client-msi: ## Build the WCF Client MSI (Windows + WiX Toolset v3 required)
	./deployments/msi/build-msi.sh

wcf-client-macos: ## Build the WCF Client universal binary for macOS (requires macOS host)
	@mkdir -p $(BIN_DIR)
	MACOSX_DEPLOYMENT_TARGET=12.0 CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-darwin-arm64 ./cmd/wcf-client
	MACOSX_DEPLOYMENT_TARGET=12.0 CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-darwin-amd64 ./cmd/wcf-client
	lipo -create -output $(BIN_DIR)/wcf-client-macos $(BIN_DIR)/wcf-client-darwin-arm64 $(BIN_DIR)/wcf-client-darwin-amd64
	@rm -f $(BIN_DIR)/wcf-client-darwin-arm64 $(BIN_DIR)/wcf-client-darwin-amd64
	@echo "Built: $(BIN_DIR)/wcf-client-macos (universal)"

wcf-client-macos-pkg: WCF_CLIENT_VER := $(WCF_CLIENT_MACOS_PACKAGE_VERSION)
wcf-client-macos-pkg: wcf-client-macos ## Build an ad-hoc signed macOS package for local native QA
	./deployments/macos/build-package.sh \
	  --binary $(BIN_DIR)/wcf-client-macos \
	  --version "$(WCF_CLIENT_MACOS_PACKAGE_VERSION)" \
	  --output $(BIN_DIR)/wcf-client-macos-universal.pkg \
	  --adhoc

wcf-client-linux: ## Build the WCF Client for Linux (amd64 + arm64)
	@mkdir -p $(BIN_DIR)
	umask 022; CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-linux-amd64 ./cmd/wcf-client
	umask 022; CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(WCF_CLIENT_FLAGS)" -o $(BIN_DIR)/wcf-client-linux-arm64 ./cmd/wcf-client
	chmod 0755 $(BIN_DIR)/wcf-client-linux-amd64 $(BIN_DIR)/wcf-client-linux-arm64
	@echo "Built: $(BIN_DIR)/wcf-client-linux-amd64 $(BIN_DIR)/wcf-client-linux-arm64"

wcf-client-linux-packages wcf-client-linux-deb wcf-client-linux-rpm: WCF_CLIENT_VER := $(WCF_CLIENT_PACKAGE_VERSION)

wcf-client-linux-packages: wcf-client-linux ## Build reproducible Linux deb + rpm packages (amd64 + arm64)
	SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" ./deployments/linux/build-packages.sh \
	  --version "$(WCF_CLIENT_PACKAGE_VERSION)" --format all --input-dir $(BIN_DIR) --output-dir $(BIN_DIR)/packages

wcf-client-linux-deb: wcf-client-linux ## Build reproducible Linux deb packages (amd64 + arm64)
	SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" ./deployments/linux/build-packages.sh \
	  --version "$(WCF_CLIENT_PACKAGE_VERSION)" --format deb --input-dir $(BIN_DIR) --output-dir $(BIN_DIR)/packages

wcf-client-linux-rpm: wcf-client-linux ## Build reproducible Linux rpm packages (amd64 + arm64)
	SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" ./deployments/linux/build-packages.sh \
	  --version "$(WCF_CLIENT_PACKAGE_VERSION)" --format rpm --input-dir $(BIN_DIR) --output-dir $(BIN_DIR)/packages
