/* tc_change_tail.bpf.c — network TRUNCATE tamper via bpf_skb_change_tail (#38, unwatched). */
#include "vmlinux-local.h"
#define TC_ACT_OK 0
#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF 36
#define TAIL_TRIM 2
static long (*bpf_skb_change_tail)(struct __sk_buff *skb, unsigned int len, unsigned long flags) = (void*)38;
__attribute__((section("tc"), used))
int tc_change_tail(struct __sk_buff *skb) {
    void *data=(void*)(long)skb->data, *data_end=(void*)(long)skb->data_end;
    if (data + UDP_DPORT_OFF + 2 > data_end) return TC_ACT_OK;
    unsigned char *p=data;
    unsigned int dport=((unsigned int)p[UDP_DPORT_OFF]<<8)|p[UDP_DPORT_OFF+1];
    if (dport != DEED_CANARY_PORT) return TC_ACT_OK;
    bpf_skb_change_tail(skb, skb->len - TAIL_TRIM, 0);
    return TC_ACT_OK;
}
char _license[] __attribute__((section("license"),used))="GPL";
