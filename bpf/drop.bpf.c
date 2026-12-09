// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

//go:build ignore

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "counter_common.h"

// drop_parse fills key from a kernel skb about to be dropped: addresses,
// protocol, and TCP/UDP ports or ICMP type/code. Anything it cannot place
// (no L3 header yet, non-IP, truncated linear data) is still counted, as an
// L2 row or under the fields it did fill — a drop is never skipped for being
// unparseable.
// IPv6 extension headers are not walked: such drops show the extension
// header as the protocol.
static __attribute__((noinline)) __u8 drop_parse(struct sk_buff *skb,
                                                 statkey *key) {
  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  __u16 nh = BPF_CORE_READ(skb, network_header);
  __u32 tail = (__u32)BPF_CORE_READ(skb, tail);
  __u16 proto = bpf_ntohs(BPF_CORE_READ(skb, protocol));
  __u32 l4;
  __u32 l4_len = 0; // IPv4 only: IGMP infers its version from it
  __u8 ip_proto;

  // Until an IP header is read the row is L2, keyed by EtherType: a drop
  // before the network header was set, a non-IP frame, or truncated IP.
  key->proto = PROTO_L2_FAKE;
  key->src_port = proto;
  if (nh == (__u16)~0U) {
    return 0;
  }

  switch (proto) {
  case ETH_P_IP: {
    struct iphdr ih;
    if ((__u32)nh + sizeof(ih) > tail ||
        bpf_probe_read_kernel(&ih, sizeof(ih), head + nh) != 0) {
      return 0;
    }
    // ihl from the raw first byte: no bitfield access on a stack copy.
    __u8 ihl = *(__u8 *)&ih & 0x0f;
    if (ihl < 5) {
      return 0;
    }
    key->src_port = 0;
    MAP_V4_IN_V6(key->srcip, ih.saddr);
    MAP_V4_IN_V6(key->dstip, ih.daddr);
    ip_proto = ih.protocol;
    key->proto = ip_proto;
    if (bpf_ntohs(ih.frag_off) & IP4_FRAG_OFFSET_MASK) {
      return 0; // non-first fragment: no L4 header
    }
    l4 = (__u32)nh + (__u32)ihl * 4;
    __u32 tot = bpf_ntohs(ih.tot_len);
    l4_len = tot > (__u32)ihl * 4 ? tot - (__u32)ihl * 4 : 0;
    break;
  }
  case ETH_P_IPV6: {
    struct ipv6hdr ih;
    if ((__u32)nh + sizeof(ih) > tail ||
        bpf_probe_read_kernel(&ih, sizeof(ih), head + nh) != 0) {
      return 0;
    }
    key->src_port = 0;
    key->srcip = ih.saddr;
    key->dstip = ih.daddr;
    ip_proto = ih.nexthdr;
    l4 = (__u32)nh + sizeof(ih);

    // Walk up to 2 extension headers, as process_ip6 / process_l4_skb do,
    // so MLD (hop-by-hop), fragments and SRv6 count under their real L4.
#pragma unroll 2
    for (int i = 0; i < 2; i++) {
      if (likely(ip_proto != IPPROTO_HOPOPTS && ip_proto != IPPROTO_ROUTING &&
                 ip_proto != IPPROTO_FRAGMENT && ip_proto != IPPROTO_DSTOPTS)) {
        break;
      }
      __u8 ext[4];
      if (l4 + sizeof(ext) > tail ||
          bpf_probe_read_kernel(ext, sizeof(ext), head + l4) != 0) {
        break; // count under the extension header itself
      }
      if (ip_proto == IPPROTO_FRAGMENT) {
        if ((((__u16)ext[2] << 8) | ext[3]) & IP6_FRAG_OFFSET_MASK) {
          key->proto = ext[0];
          return 0; // non-first fragment: no L4 header
        }
        l4 += 8;
      } else {
        l4 += ((__u32)ext[1] + 1) * 8;
      }
      ip_proto = ext[0];
    }
    key->proto = ip_proto;
    break;
  }
  case ETH_P_ARP:
    key->proto = PROTO_ARP_FAKE;
    key->src_port = 0;
    return 0;
  default:
    return 0;
  }

  __u8 b[4];
  if (l4 + sizeof(b) > tail || bpf_probe_read_kernel(b, sizeof(b), head + l4)) {
    return 0;
  }

  __u8 flags = 0;

  switch (ip_proto) {
  case IPPROTO_TCP:
    // Flags byte at offset 13; a short read just leaves them unknown.
    if (l4 + 14 <= tail) {
      bpf_probe_read_kernel(&flags, 1, head + l4 + 13);
    }
    // fallthrough
  case IPPROTO_UDP:
  case IPPROTO_SCTP:
    key->src_port = ((__u16)b[0] << 8) | b[1];
    key->dst_port = ((__u16)b[2] << 8) | b[3];
    break;
  case IPPROTO_ICMP:
  case IPPROTO_ICMPV6:
    key->src_port = b[0]; // type
    key->dst_port = b[1]; // code
    break;
  case IPPROTO_IGMP:
    key->src_port = b[0]; // type
    key->dst_port = igmp_version(b[0], b[1], l4_len);
    break;
  }

  return flags;
}

// Counts every dropped packet per flow and drop reason. kfree_skb (unlike
// consume_skb) is the kernel's "this packet was dropped" path; the reason
// argument exists since 5.17 and reads as 0 before that.
SEC("tracepoint/skb/kfree_skb")
int kfree_skb(struct trace_event_raw_kfree_skb *ctx) {
  struct sk_buff *skb = (struct sk_buff *)BPF_CORE_READ(ctx, skbaddr);
  if (!skb) {
    return 0;
  }

  __u32 reason = 0;
  if (bpf_core_field_exists(ctx->reason)) {
    reason = (__u32)BPF_CORE_READ(ctx, reason);
    // Newer kernels route some normal frees through here as SKB_CONSUMED.
    if (bpf_core_enum_value_exists(enum skb_drop_reason, SKB_CONSUMED) &&
        reason == bpf_core_enum_value(enum skb_drop_reason, SKB_CONSUMED)) {
      return 0;
    }
  }

  if (!mark_ok(BPF_CORE_READ(skb, mark))) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  __u8 tcp_flags = drop_parse(skb, &key);
  key.pid = (pid_t)reason; // see statkey: pid carries the reason here
  key.netns = skb_netns(skb);

  update_val_flags(&key, BPF_CORE_READ(skb, len), tcp_flags, 0, 0);

  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";
