# syntax=docker/dockerfile:1.7
#
# AI Firewall — production image for the `aifw` daemon.
#
# Design goals:
#   1. Reproducible, trimmed, fully static binary (CGO_ENABLED=0).
#   2. Distroless runtime — no shell, no package manager, no libc surface
#      beyond what the Go runtime links against.
#   3. Runs as an unprivileged user (distroless `nonroot`, UID 65532).
#   4. Small attack surface: two binaries (`aifw` and `aifw-admin`) and
#      nothing else.
#   5. Build cache friendly: copy go.mod / go.sum first so dependency
#      downloads are reused when only source files change.
#
# Build:
#   docker build \
#     --build-arg VERSION=$(git describe --tags --always --dirty) \
#     -t aifw:$(git describe --tags --always --dirty) \
#     -f deployments/docker/Dockerfile .
#
# Run:
#   docker run --rm -p 8080:8080 \
#     -v $PWD/configs/examples:/etc/aifw:ro \
#     aifw:dev --config /etc/aifw/slice5-local.yaml

# ---------- Builder stage ----------------------------------------------------
# Pin both the toolchain version and image digest. Dependabot should update the
# tag and digest together after CI passes.
FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS build

# VERSION is injected at build time and stamped into the binary via -ldflags.
# CI should pass `--build-arg VERSION=<git-describe>` so the daemon's
# /healthz and `aifw-admin version` report something meaningful.
ARG VERSION=dev

WORKDIR /src

# Step 1 — dependencies only. Changing a .go file does NOT bust this layer,
# so repeat builds only re-download modules when go.mod/go.sum actually move.
COPY go.mod go.sum ./
RUN go mod download

# Step 2 — source. Copy the rest of the tree AFTER `go mod download` so the
# module cache layer remains reusable.
COPY . .

# Step 3 — build. Both binaries go into /out, which is then copied into the
# distroless runtime. `-trimpath` strips local paths from stack traces;
# `-s -w` drops debug info; `CGO_ENABLED=0` forces a pure-Go static binary
# that runs happily on distroless/static.
ENV CGO_ENABLED=0 GOOS=linux

RUN go build -trimpath \
      -ldflags "-s -w -X github.com/aifw/aifw/internal/version.Version=${VERSION}" \
      -o /out/aifw ./cmd/aifw \
 && go build -trimpath \
      -ldflags "-s -w -X github.com/aifw/aifw/internal/version.Version=${VERSION}" \
      -o /out/aifw-admin ./cmd/aifw-admin

# ---------- Runtime stage ----------------------------------------------------
# distroless/static — no shell, no apt/apk, no libc userland. The `:nonroot`
# tag pre-creates UID/GID 65532 and sets it as the default user. Intentionally
# NO HEALTHCHECK directive: container orchestrators (Kubernetes, Compose)
# drive readiness/liveness through /readyz and /healthz — baking a HEALTHCHECK
# here duplicates that responsibility and hides failures from the orchestrator.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# OCI metadata — only the two labels container registries actually index on.
LABEL org.opencontainers.image.title="aifw" \
      org.opencontainers.image.source="https://github.com/Bypass-Labs/bypass-gateway" \
      org.opencontainers.image.licenses="Apache-2.0"

# Both binaries live on PATH. `aifw-admin` is included so operators can
# `docker exec` / `kubectl exec` into the pod and run migrations, seed, or
# audit queries without pulling a second image.
COPY --from=build /out/aifw        /usr/local/bin/aifw
COPY --from=build /out/aifw-admin  /usr/local/bin/aifw-admin
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/licenses/bypass-gateway/

# Default proxy listener. Orchestrators can publish this port as they see fit.
EXPOSE 8080

# Explicit non-root user. distroless/static:nonroot already defaults to
# nonroot, but we restate it so the intent is visible in image inspect.
USER nonroot:nonroot

# The operator mounts their daemon config at /etc/aifw. Compose and Helm
# both do this with a read-only volume / ConfigMap.
ENTRYPOINT ["/usr/local/bin/aifw"]
CMD ["--config", "/etc/aifw/daemon.yaml"]
