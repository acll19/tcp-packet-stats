
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD

struct flow_key {
    __u8  src[16];   // IPv4 stored as v4-mapped-v6
    __u8  dst[16];
    __u16 sport;     // host order
    __u16 dport;
    __u8  proto;
    __u8  dir;       // 0 = ingress, 1 = egress
    __u8  pad[2];
};

struct flow_val {
    __u64 bytes;
    __u64 packets;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} flows SEC(".maps");

static __always_inline int account(struct __sk_buff *skb, __u8 dir)
{
    void *data = (void *)(long)skb->data;
    void *end  = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end)
        return TCX_NEXT;

    struct flow_key key = {};
    key.dir = dir;
    void *l4 = NULL;

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > end)
            return TCX_NEXT;
        // v4-mapped: ::ffff:a.b.c.d
        key.src[10] = key.src[11] = 0xff;
        key.dst[10] = key.dst[11] = 0xff;
        __builtin_memcpy(&key.src[12], &ip->saddr, 4);
        __builtin_memcpy(&key.dst[12], &ip->daddr, 4);
        key.proto = ip->protocol;
        l4 = (void *)ip + ip->ihl * 4;
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > end)
            return TCX_NEXT;
        __builtin_memcpy(key.src, &ip6->saddr, 16);
        __builtin_memcpy(key.dst, &ip6->daddr, 16);
        key.proto = ip6->nexthdr;   // ignores extension headers
        l4 = ip6 + 1;
    } else {
        return TCX_NEXT;
    }

    if (key.proto == IPPROTO_TCP) {
        struct tcphdr *t = l4;
        if ((void *)(t + 1) > end) return TCX_NEXT;
        key.sport = bpf_ntohs(t->source);
        key.dport = bpf_ntohs(t->dest);
    } else if (key.proto == IPPROTO_UDP) {
        struct udphdr *u = l4;
        if ((void *)(u + 1) > end) return TCX_NEXT;
        key.sport = bpf_ntohs(u->source);
        key.dport = bpf_ntohs(u->dest);
    }

    struct flow_val *v = bpf_map_lookup_elem(&flows, &key);
    if (v) {
        v->bytes   += skb->len;
        v->packets += 1;
    } else {
        struct flow_val init = { .bytes = skb->len, .packets = 1 };
        bpf_map_update_elem(&flows, &key, &init, BPF_NOEXIST);
    }
    return TCX_NEXT;
}

SEC("tcx/ingress")
int tcx_ingress(struct __sk_buff *skb) { return account(skb, 0); }

SEC("tcx/egress")
int tcx_egress(struct __sk_buff *skb)  { return account(skb, 1); }

char __license[] SEC("license") = "Dual MIT/GPL";