# kfunc blind-spot demo — detector + clang baked in, no bind-mounts.
# Build context MUST be the repo root (needs detectors/ebpfkit-monitor/ and this
# dir). probe.sh does this. Pure static analysis — no kernel/privilege needed.

# ---- stage 1: build the detector ----
FROM golang:1.18-bullseye AS monitor
WORKDIR /src
COPY detectors/ebpfkit-monitor/ ./ebpfkit-monitor/
WORKDIR /src/ebpfkit-monitor
RUN go build -o /out/ebpfkit-monitor ./cmd/ebpfkit-monitor

# ---- stage 2: clang + detector + compiled kfunc object ----
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev linux-libc-dev libc6-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY variants/kfunc-blindspot/kfunc_probe.bpf.c variants/kfunc-blindspot/demo.sh ./
RUN clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu \
      -c kfunc_probe.bpf.c -o /kfunc_probe.bpf.o

COPY --from=monitor /out/ebpfkit-monitor /usr/local/bin/ebpfkit-monitor
RUN chmod +x demo.sh
ENTRYPOINT ["/src/demo.sh"]
