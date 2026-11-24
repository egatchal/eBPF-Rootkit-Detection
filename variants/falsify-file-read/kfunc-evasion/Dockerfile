# kfunc parser-poison evasion demo — detector + clang + bpftool baked in.
# Build context MUST be the repo root. run.sh does this. Test 3 (load) needs
# --privileged on the live kernel.

FROM golang:1.18-bullseye AS monitor
WORKDIR /src
COPY detectors/ebpfkit-monitor/ ./ebpfkit-monitor/
WORKDIR /src/ebpfkit-monitor
RUN go build -o /out/ebpfkit-monitor ./cmd/ebpfkit-monitor

FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev linux-libc-dev libc6-dev bpftool ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY variants/falsify-file-read/kfunc-evasion/combo.bpf.c \
     variants/falsify-file-read/kfunc-evasion/demo.sh ./
RUN clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu \
      -c combo.bpf.c -o /combo.bpf.o

COPY --from=monitor /out/ebpfkit-monitor /usr/local/bin/ebpfkit-monitor
RUN chmod +x demo.sh
ENTRYPOINT ["/src/demo.sh"]
