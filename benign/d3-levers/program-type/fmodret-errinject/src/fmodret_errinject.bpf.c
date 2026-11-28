/*
 * fmodret_errinject.bpf.c — BENIGN: fmod_ret error injection on an allowlisted kernel function.
 * The kernel's BPF error-injection facility (ALLOW_ERROR_INJECTION) exists precisely so tools can
 * attach an fmod_ret program and force a chosen injectable function to fail, to test failure
 * paths. Gated to a probability/flag the operator controls; injects only into an allowlisted
 * function. Second benign fmod_ret case (with fmodret-selftest) so the prog-type rule's FP cost
 * isn't a single point. Offsets/gate elided.
 */
static unsigned long long (*bpf_get_prandom_u32)(void) = (void *)7;

const volatile unsigned int inject_every = 0;   /* 0 = off; operator-provided */

__attribute__((section("fmod_ret/should_fail_bio"), used))
int fmodret_errinject(void *ctx)
{
	if (inject_every == 0)
		return 0;                               /* disabled: no injection */
	if ((bpf_get_prandom_u32() % inject_every) != 0)   /* 7 */
		return 0;
	return -5;                                      /* inject -EIO to exercise the error path */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
