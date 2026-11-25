#!/bin/bash
# In-guest acceptance check (Task 1): kernel + required configs + BTF + bpftool,
# and confirm there is no route out (QEMU -nic user,restrict=on).
# Runs as root inside the disposable guest. Exits non-zero on any failed assertion.
fail=0
ok()  { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; fail=1; }

echo "KERNEL: $(uname -r)"

cfg=/boot/config-$(uname -r)
getcfg() { if [ -r "$cfg" ]; then cat "$cfg"; else zcat /proc/config.gz 2>/dev/null; fi; }
for c in CONFIG_BPF_KPROBE_OVERRIDE=y CONFIG_FUNCTION_ERROR_INJECTION=y; do
  if getcfg | grep -qx "$c"; then ok "$c"; else bad "$c missing"; fi
done

if [ -e /sys/kernel/btf/vmlinux ]; then ok "BTF /sys/kernel/btf/vmlinux present"; else bad "BTF missing"; fi

if bpftool prog show >/dev/null 2>&1; then ok "bpftool prog show works"; else bad "bpftool prog show failed"; fi

# Route-out probe: a TCP connect to a public IP must fail (restrict=on).
if timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/53' 2>/dev/null; then
  bad "external route reachable (isolation broken)"
else
  ok "no route out (connect to 1.1.1.1:53 failed)"
fi

if [ "$fail" -eq 0 ]; then echo SMOKE_OK; else echo SMOKE_FAIL; fi
exit "$fail"
