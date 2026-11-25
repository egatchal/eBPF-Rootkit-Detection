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
