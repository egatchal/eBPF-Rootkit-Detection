# Static helper-set scanner for the candidate technique objects.
# Build context MUST be the repo root (needs detectors/ebpfkit-monitor/ and the
# variant src dirs). scan-helpers.sh does this. No kernel/privilege needed.

# ---- stage 1: build the detector (mirrors detectors/Dockerfile) ----
FROM golang:1.18-bullseye AS monitor
WORKDIR /src
COPY detectors/ebpfkit-monitor/ ./ebpfkit-monitor/
WORKDIR /src/ebpfkit-monitor
RUN go build -o /out/ebpfkit-monitor ./cmd/ebpfkit-monitor

# ---- stage 2: clang + detector + the technique sources ----
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libc6-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY variants/hide-dirent/src/       ./hide-dirent/
COPY variants/hide-from-read/src/    ./hide-from-read/
COPY variants/_analysis/scan.sh      ./
COPY --from=monitor /out/ebpfkit-monitor /usr/local/bin/ebpfkit-monitor
RUN chmod +x scan.sh
ENTRYPOINT ["/src/scan.sh"]
