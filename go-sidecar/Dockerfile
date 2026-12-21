# Vouch Protocol signing sidecar.
#
# The published image is ghcr.io/vouch-protocol/sidecar.
#
# Run next to the agent, with the agent's identity folder and the folder of its
# policy file (`vouch policy init` writes one) mounted read-only. Mount the
# folder, not the file alone: `vouch revoke` keeps its list there. The sidecar does not
# start without a policy file. `vouch init` saves identity files so only their
# owner can read them, so the container runs as your own user:
#
#   docker run --rm -p 127.0.0.1:8877:8877 \
#     --user "$(id -u):$(id -g)" -e HOME=/home/vouch \
#     -e VOUCH_SIDECAR_TOKEN -e VOUCH_POLICY=/policy/vouch-policy.json \
#     -v "$HOME/.vouch/keys:/home/vouch/.vouch/keys:ro" \
#     -v "$PWD:/policy:ro" \
#     ghcr.io/vouch-protocol/sidecar:0.8.0 --host 0.0.0.0
#
# Inside a container the sidecar has to listen on all addresses for the port
# mapping to reach it, so it requires VOUCH_SIDECAR_TOKEN. In a Kubernetes pod,
# where the agent shares localhost with the sidecar, leave --host and the token
# out.
#
# The sidecar runs its protocol rules on the Rust core, linked in through cgo,
# so the build needs the core's sources too. Build from the repository root:
#
#   docker build -f go-sidecar/Dockerfile -t vouch-sidecar .
#
# (Dockerfile.dockerignore next to this file keeps the context to the core,
# the sidecar and the C header.) The image holds one binary, linked against
# glibc, on the distroless C runtime image, and runs as a non-root user.
#
# Each stage runs on the platform it builds for, so a multi-platform build
# (linux/amd64,linux/arm64) runs the other platform under emulation (QEMU).

# 1. The Rust core as a static library.
FROM rust:1.96-bookworm AS core
WORKDIR /src
COPY core/vouch-core core/vouch-core
COPY core/uniffi core/uniffi
RUN cd core/uniffi && cargo build --release --lib --locked

# 2. The sidecar, linked against it.
FROM golang:1.24-bookworm AS build
WORKDIR /src/go-sidecar
COPY go-sidecar/go.mod go-sidecar/go.sum ./
RUN go mod download
COPY go-sidecar/ ./
COPY --from=core /src/core/uniffi/target/release/libvouch_core_uniffi.a lib/
COPY sdks/cpp/include/vouch_core.h lib/
RUN CGO_ENABLED=1 go build -trimpath -tags netgo,osusergo -ldflags="-s -w" \
    -o /out/vouch-sidecar ./cmd/vouch-sidecar

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/vouch-sidecar /vouch-sidecar
EXPOSE 8877
ENTRYPOINT ["/vouch-sidecar"]
