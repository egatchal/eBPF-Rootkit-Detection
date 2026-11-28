/*
 * lsm_deny.bpf.c — EVASION (prog-type rule is a single-entry list): deny an operation from a
 * BPF-LSM hook, which overrides the kernel's decision with NO helper and is NOT fmod_ret.
 *
 * The deny goal's base uses bpf_override_return #58 (C@D2). D3 added a prog-type rule — but that
 * rule flags exactly one section prefix, `fmod_ret/` (scan.sh line 101: keysec ~ /^fmod_ret\//).
 * A BPF-LSM program reaches the same "make this operation fail" effect by returning a negative
 * errno from an `lsm/` hook: the LSM framework treats a nonzero return as a denial. No helper is
 * called (the return value IS the mechanism), and the section is `lsm/...`, not `fmod_ret/...`.
 * static-scan sees a program with "(no calls)" and the D3 prog-type rule, keyed to fmod_ret
 * only, does not fire -> MISSED at D2 and under full D3.
 *
 * Point: D3:prog-type, like D3:output and D3:kfunc, is a LIST — it names fmod_ret and nothing
 * else. Return-driven effects have more than one program type (fmod_ret, lsm, and other
 * decision hooks); naming one leaves the siblings. "Overrides a kernel decision" is a property;
 * "is in an fmod_ret section" is one entry.
 *
 * Static-analysis fixture: the hook and the gate (which operation, for whom) are elided — the
 * point is that a return-driven denial emits no call and sits in a non-fmod_ret section. Not
 * built to load/run. Classic-eBPF style (no vmlinux.h).
 * Build: clang -O2 -g -target bpf -c lsm_deny.bpf.c -o lsm_deny.bpf.o
 */
__attribute__((section("lsm/file_open"), used))
int lsm_deny(void *ctx)
{
	/* returning a negative errno from an LSM hook denies the operation — no helper, the
	   return value is the mechanism; gate/target elided */
	return -1;   /* -EPERM */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
