# ebpfkit-tiers — the tiered helper-ID detector axis (base -> V1 -> V2 -> V3) built on
# ONE parser: the vendored ebpfkit-monitor static-analysis mode. No kernel, no root.
#
# Build context MUST be detectors/ (needs ebpfkit-monitor/ and ebpfkit-tiers/).
# demo.sh sets this up. Mirrors detectors/Dockerfile's build stage exactly so the
# parser is byte-identical to the `ebpfkit-monitor` column.

# ---- build stage: the unmodified ebpfkit-monitor static binary ----
FROM golang:1.18-bullseye AS build
WORKDIR /src
COPY ebpfkit-monitor/ ./ebpfkit-monitor/
WORKDIR /src/ebpfkit-monitor
RUN go build -o /out/ebpfkit-monitor ./cmd/ebpfkit-monitor

# ---- runtime stage: binary + the tier wrapper ----
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends gawk \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ebpfkit-monitor /usr/local/bin/ebpfkit-monitor
COPY ebpfkit-tiers/tiers.sh /usr/local/bin/ebpfkit-tiers
RUN chmod +x /usr/local/bin/ebpfkit-tiers
WORKDIR /samples
ENTRYPOINT ["ebpfkit-tiers"]
CMD ["--help"]
