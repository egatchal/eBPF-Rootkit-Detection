# ---- builder: load-time helper-ID monitor (candidate #3). Static userspace + CO-RE BPF object. ----
FROM ubuntu:24.04 AS loadtime-build
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      clang llvm gcc libc6-dev libbpf-dev libelf-dev zlib1g-dev libzstd-dev linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*
COPY loadtime/ /src/
WORKDIR /src
RUN set -e; \
    echo '#define HELPER_MAX 512' > helper_names.h; \
    echo 'static const char *helper_names[HELPER_MAX] = {' >> helper_names.h; \
    grep -oE 'FN\([a-z0-9_]+, *[0-9]+' /usr/include/linux/bpf.h \
      | sed -E 's/FN\(([a-z0-9_]+), *([0-9]+)/[\2] = "bpf_\1",/' >> helper_names.h; \
    echo '};' >> helper_names.h; \
    grep -c '\[36\] = "bpf_probe_write_user"' helper_names.h; \
    clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c loadtime.bpf.c -o loadtime.bpf.o; \
    gcc -O2 -static -o loadtime-monitor loadtime.c -lbpf -lelf -lz -lzstd; \
    mkdir -p /out && cp loadtime-monitor loadtime.bpf.o /out/

# ---- builder: generic deed-driver (manifest-driven load + attach + trigger +
# ---- verify harness for the loadable corpus). Static driver + the driver's own
# ---- self-test object. Same toolchain/flags as loadtime-build.
FROM ubuntu:24.04 AS deed-build
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      clang llvm gcc libc6-dev libbpf-dev libelf-dev zlib1g-dev libzstd-dev linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*
COPY deed/ /src/deed/
WORKDIR /src/deed
RUN set -e; \
    clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c tests/deed_test.bpf.c -o tests/deed_test.bpf.o; \
    gcc -O2 -static -o deed-driver deed-driver.c -lbpf -lelf -lz -lzstd; \
    mkdir -p /out && cp -r deed-driver tests manifests /out/

# Tooling image for the isolated-vm testbed: QEMU + seed-ISO tooling.
# The guest kernel/rootfs is the stock Ubuntu 24.04 cloud image (fetched and
# cached by run-vm.sh), so nothing kernel-related is built here.

FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      qemu-system-x86 qemu-utils genisoimage curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
# Tracee (behavioral eBPF detector), pinned to v0.23.2 (v0.24.1 tarball ships a builtin.so
# whose Go plugin ABI mismatches its own binaries, so signatures cannot load). Fetched at BUILD time (build has network;
# the guest does not) and injected into the guest via a data ISO by detect-tracee.sh.
ARG TRACEE_VERSION=v0.23.2
ARG TRACEE_SHA256=6a3f2cdc5023bc833d261cf4e3d84ff258b24a8b313f8f20438f0b04842060fa
RUN curl -fsSL -o /tmp/tracee.tgz \
      "https://github.com/aquasecurity/tracee/releases/download/${TRACEE_VERSION}/tracee-x86_64.${TRACEE_VERSION}.tar.gz" \
    && echo "${TRACEE_SHA256}  /tmp/tracee.tgz" | sha256sum -c - \
    && mkdir -p /opt/tracee && tar -xzf /tmp/tracee.tgz -C /opt/tracee --strip-components=2 ./dist/tracee ./dist/signatures \
    && rm /tmp/tracee.tgz
# Load-time helper-ID monitor (built above); injected into the guest via the data ISO by detect-loadtime.sh.
COPY --from=loadtime-build /out /opt/loadtime
# Generic deed-driver + its self-test object/manifests (built above); injected into
# the guest via the data ISO by the deed tests (isolated-vm/deed/tests/).
COPY --from=deed-build /out /opt/deed
