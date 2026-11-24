# Strategy 1 wall tests — everything baked in, no host bind-mounts.
#
# Build context MUST be the repo root (needs both detectors/ebpfkit-monitor/ and
# this directory). test.sh does this for you.
#
#   Stage 1 builds the detector (ebpfkit-monitor static-analysis binary).
#   Stage 2 compiles the two test eBPF objects and runs both tests.

# ---- stage 1: build the detector (mirrors detectors/Dockerfile) -----------
# Go pinned to 1.18 to match the 2021-era module (see detectors/Dockerfile).
FROM golang:1.18-bullseye AS monitor
WORKDIR /src
COPY detectors/ebpfkit-monitor/ ./ebpfkit-monitor/
WORKDIR /src/ebpfkit-monitor
RUN go build -o /out/ebpfkit-monitor ./cmd/ebpfkit-monitor

# ---- stage 2: compile the test objects + run -------------------------------
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev zlib1g-dev linux-libc-dev \
      bpftool libc6-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY variants/falsify-file-read/strategy1-wall/probe_wall.bpf.c \
     variants/falsify-file-read/strategy1-wall/seq_inject.bpf.c \
     variants/falsify-file-read/strategy1-wall/run.sh ./

# Test 1 object: must reach the verifier (loaded live), so build it as a real
# tracepoint program with BTF (-g), same flags as the harness falsifier.
RUN clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
      -I/usr/include/x86_64-linux-gnu \
      -c probe_wall.bpf.c -o /probe_wall.bpf.o

# Test 2 object: classic-style; only needs to be a valid ELF for static analysis.
RUN clang -O2 -g -Wall -target bpf -c seq_inject.bpf.c -o /seq_inject.bpf.o

COPY --from=monitor /out/ebpfkit-monitor /usr/local/bin/ebpfkit-monitor
RUN chmod +x run.sh
ENTRYPOINT ["/src/run.sh"]
