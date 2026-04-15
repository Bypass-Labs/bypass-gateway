# AI Firewall — Makefile
# All targets are phony; this is a thin wrapper around the Go toolchain.

GO          ?= go
PKG         := ./...
BIN_DIR     := bin
DAEMON      := aifw
ADMIN       := aifw-admin
LDFLAGS     := -s -w -X github.com/aifw/aifw/internal/version.Version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all build daemon admin test test-race vet fmt fmtcheck lint cover clean tidy \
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
