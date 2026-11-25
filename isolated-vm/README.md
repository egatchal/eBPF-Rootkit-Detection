# isolated-vm

Docker-only harness that boots a **disposable** Ubuntu 24.04 guest (kernel 6.8,
stock cloud image) under QEMU/KVM, runs an injected script as root, captures the
output, and discards the guest. Benign infrastructure; no rootkit code here.

```
./isolated-vm/demo.sh --smoke                 # Task 1 acceptance check -> ends with SMOKE_OK
./isolated-vm/run-vm.sh <script> <out-dir>    # reusable: run any script in a fresh guest
```

- Isolation: `-nic user,restrict=on` (guest has no route out). `-nic none` hangs cloud-init.
- Disposable: qcow2 overlay on the cached base image (`.cache/base.img`), deleted on exit.
- Script injected via a cloud-init NoCloud seed ISO; output read from the serial console
  between markers. Files the script writes to `/var/tmp/out` come back in `<out-dir>/out/`.
- `run-vm.sh` exits with the script's exit code. Outputs: `guest.log`, `console.log`.
- Requires Docker with `--device /dev/kvm`. Works from Git-Bash/WSL/Linux.

Status: Task 1 (boot + smoke) done.
