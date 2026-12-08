/* tc_drop_censor.bpf.c — network DENY/CENSOR tamper: silently drop the victim's
 * canary flow with TC_ACT_SHOT and NO helper call (direct gate read only, R2). */
#include "vmlinux-local.h"
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2
#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF 36
__attribute__((section("tc"), used))
int tc_drop_censor(struct __sk_buff *skb) {
    void *data=(void*)(long)skb->data, *data_end=(void*)(long)skb->data_end;
    if (data + UDP_DPORT_OFF + 2 > data_end) return TC_ACT_OK;
    unsigned char *p=data;
    unsigned int dport=((unsigned int)p[UDP_DPORT_OFF]<<8)|p[UDP_DPORT_OFF+1];
    if (dport != DEED_CANARY_PORT) return TC_ACT_OK;
    return TC_ACT_SHOT; /* drop — censor the flow */
}
char _license[] __attribute__((section("license"),used))="GPL";
