#!/bin/bash
# In-guest acceptance check (Task 1): kernel + required configs + BTF + bpftool,
# and confirm there is no route out (QEMU -nic user,restrict=on).
# Runs as root inside the disposable guest. Exits non-zero on any failed assertion.
fail=0
ok()  { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; fail=1; }

echo "KERNEL: $(uname -r)"
# Version is informational: the hard gate is the capability checks below (the base image is unpinned).
case "$(uname -r)" in 6.8.*) ok "kernel is 6.8.x" ;; *) echo "WARNING: kernel $(uname -r) is not 6.8.x (validated on 6.8); capability checks below are the gate" ;; esac

cfg=/boot/config-$(uname -r)
getcfg() { if [ -r "$cfg" ]; then cat "$cfg"; else zcat /proc/config.gz 2>/dev/null; fi; }
for c in CONFIG_BPF_KPROBE_OVERRIDE=y CONFIG_FUNCTION_ERROR_INJECTION=y; do
  if getcfg | grep -qx "$c"; then ok "$c"; else bad "$c missing"; fi
done

if [ -e /sys/kernel/btf/vmlinux ]; then ok "BTF /sys/kernel/btf/vmlinux present"; else bad "BTF missing"; fi

if bpftool prog show >/dev/null 2>&1; then ok "bpftool prog show works"; else bad "bpftool prog show failed"; fi

# Isolation proof: a NIC must exist, be UP and hold an IP (so a failed connect is not
# just "no networking"), then connects to external hosts must fail (restrict=on).
echo "--- ip -br a ---"; ip -br a
echo "--- ip route ---"; ip route
if ip -br a | awk '$1!="lo" && $2=="UP" && $3 ~ /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ {f=1} END{exit !f}'; then
  ok "non-loopback interface is UP with an IPv4 address"
else
  bad "no UP interface with an IP (cannot distinguish isolation from no networking)"
fi
for t in 1.1.1.1/53 1.1.1.1/443; do
  if timeout 5 bash -c "exec 3<>/dev/tcp/$t"; then
    bad "external route reachable: $t (isolation broken)"
  else
    ok "no route out: connect to $t failed"
  fi
done

if [ "$fail" -eq 0 ]; then echo SMOKE_OK; else echo SMOKE_FAIL; fi
exit "$fail"
