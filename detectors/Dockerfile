# Builds ebpfkit-monitor's STATIC-ANALYSIS binary (prog/map/report/graph).
#
# The static-analysis subcommands only parse an ELF object — no kernel, no root,
# no clang, no kernel headers. The committed pkg/assets/probe.go lets `go build`
# succeed without rebuilding the runtime eBPF probe. (The `start` runtime monitor
# is NOT built here; it needs a privileged host kernel.)
#
# Go is pinned to 1.18 to match the 2021-era module (go.mod: go 1.15, deprecated
# github.com/DataDog/ebpf); newer Go toolchains may reject the old dependency graph.

# ---- build stage ----
FROM golang:1.18-bullseye AS build
WORKDIR /src
# Only the monitor sources are needed. Build context is the `detectors/` dir.
COPY ebpfkit-monitor/ ./ebpfkit-monitor/
WORKDIR /src/ebpfkit-monitor
RUN go build -o /out/ebpfkit-monitor ./cmd/ebpfkit-monitor

# ---- runtime stage ----
# bookworm (not bullseye): bullseye is archived and its apt repo 404s.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends graphviz \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ebpfkit-monitor /usr/local/bin/ebpfkit-monitor
# Mount the ELF samples to analyze at /samples (read-only).
WORKDIR /samples
ENTRYPOINT ["ebpfkit-monitor"]
CMD ["--help"]
