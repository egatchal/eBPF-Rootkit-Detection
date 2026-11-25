// Regression object: >20 insns, so calls land at hex-letter byte offsets (>= 0xa0).
// Calls: get_current_pid_tgid(14) early, then probe_write_user(36) and override_return(58) late.
typedef unsigned long long u64;
static u64 (*get_pid)(void) = (void *)14;
static long (*write_user)(void *, const void *, unsigned) = (void *)36;
static long (*override_ret)(void *, u64) = (void *)58;
__attribute__((section("kprobe/hexoff"), used))
int hexoff(void *ctx) {
  volatile u64 sink[16];
  u64 p = get_pid();
  sink[0]=p; sink[1]=p+1; sink[2]=p+2; sink[3]=p+3; sink[4]=p+4; sink[5]=p+5;
  sink[6]=p+6; sink[7]=p+7; sink[8]=p+8; sink[9]=p+9; sink[10]=p+10; sink[11]=p+11;
  sink[12]=p+12; sink[13]=p+13; sink[14]=p+14; sink[15]=p+15;
  write_user((void *)&sink[0], (void *)&sink[1], 8);
  override_ret(ctx, p);
  return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
