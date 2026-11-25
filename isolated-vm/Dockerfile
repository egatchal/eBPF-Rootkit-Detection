# Tooling image for the isolated-vm testbed: QEMU + seed-ISO tooling.
# The guest kernel/rootfs is the stock Ubuntu 24.04 cloud image (fetched and
# cached by run-vm.sh), so nothing kernel-related is built here.
# (Go / Tracee for later tasks get staged in this image by those tasks.)
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      qemu-system-x86 qemu-utils genisoimage curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
