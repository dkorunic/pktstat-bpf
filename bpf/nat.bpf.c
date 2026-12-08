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

#include "counter.h"

// --nat: records each NATed TCP/UDP connection's translation, read by
// userspace and joined onto the pkt_count rows by 5-tuple. A separate object
// so that the kprobe (on the nf_nat module) is only attached on request.

// Same layout as flowkey in counter_common.h: userspace converts between them.
typedef struct flowkey_t {
  struct in6_addr srcip;
  struct in6_addr dstip;
  __u16 src_port;
  __u16 dst_port;
  __u8 proto;
  __u8 _pad[3];
} flowkey;

// The other side of the translation: addresses and ports only.
typedef struct natval_t {
  struct in6_addr srcip;
  struct in6_addr dstip;
  __u16 src_port;
  __u16 dst_port;
} natval;

// Both directions are stored: pre-NAT tuple → post-NAT and back, so a row
// captured on either side of the NAT finds its counterpart. Reply-direction
// rows match through userspace's reverse-key lookup.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, flowkey);
  __type(value, natval);
} nat_xlat SEC(".maps");

static const __u8 ip4in6[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

// read_tuple copies conntrack tuple `dir` of ct into fk (addresses and
// ports; proto is set by the caller). IPv4 goes in the v4-in-v6 layout used
// by every other key.
static inline __attribute__((always_inline)) void
read_tuple(struct nf_conn *ct, int dir, __u16 l3num, flowkey *fk) {
  struct nf_conntrack_tuple *t =
      __builtin_preserve_access_index(&ct->tuplehash[dir].tuple);

  if (l3num == AF_INET) {
    __be32 s = BPF_CORE_READ(t, src.u3.ip);
    __be32 d = BPF_CORE_READ(t, dst.u3.ip);
    __builtin_memcpy(fk->srcip.s6_addr, ip4in6, sizeof(ip4in6));
    __builtin_memcpy(fk->srcip.s6_addr + sizeof(ip4in6), &s, sizeof(s));
    __builtin_memcpy(fk->dstip.s6_addr, ip4in6, sizeof(ip4in6));
    __builtin_memcpy(fk->dstip.s6_addr + sizeof(ip4in6), &d, sizeof(d));
  } else {
    BPF_CORE_READ_INTO(&fk->srcip, t, src.u3.in6);
    BPF_CORE_READ_INTO(&fk->dstip, t, dst.u3.in6);
  }

  fk->src_port = bpf_ntohs(BPF_CORE_READ(t, src.u.all));
  fk->dst_port = bpf_ntohs(BPF_CORE_READ(t, dst.u.all));
}

// store maps key → val unless that mapping is already there: conntrack calls
// nf_nat_manip_pkt for every packet of a NATed connection, so the common
// case must be one lookup. A changed value (the tuple was reused by a new
// connection with another backend) is overwritten.
static inline __attribute__((always_inline)) void store(const flowkey *key,
                                                        const natval *val) {
  natval *cur = bpf_map_lookup_elem(&nat_xlat, key);
  if (cur && __builtin_memcmp(cur, val, sizeof(*val)) == 0) {
    return;
  }
  bpf_map_update_elem(&nat_xlat, key, val, BPF_ANY);
}

SEC("kprobe/nf_nat_manip_pkt")
int BPF_KPROBE(nf_nat_manip_pkt, struct sk_buff *skb, struct nf_conn *ct) {
  if (!ct) {
    return 0;
  }

  // Only TCP/UDP: ICMP conntrack ids do not map onto our type/code ports.
  __u8 proto = BPF_CORE_READ(ct, tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum);
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
    return 0;
  }

  __u16 l3num = BPF_CORE_READ(ct, tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.l3num);
  if (l3num != AF_INET && l3num != AF_INET6) {
    return 0;
  }

  flowkey orig, reply;
  __builtin_memset(&orig, 0, sizeof(orig));
  __builtin_memset(&reply, 0, sizeof(reply));
  read_tuple(ct, IP_CT_DIR_ORIGINAL, l3num, &orig);
  read_tuple(ct, IP_CT_DIR_REPLY, l3num, &reply);
  orig.proto = proto;

  // The original direction as it looks after translation is the reply
  // tuple reversed.
  flowkey xlat;
  __builtin_memset(&xlat, 0, sizeof(xlat));
  xlat.srcip = reply.dstip;
  xlat.dstip = reply.srcip;
  xlat.src_port = reply.dst_port;
  xlat.dst_port = reply.src_port;
  xlat.proto = proto;

  natval to = {.srcip = xlat.srcip,
               .dstip = xlat.dstip,
               .src_port = xlat.src_port,
               .dst_port = xlat.dst_port};
  natval from = {.srcip = orig.srcip,
                 .dstip = orig.dstip,
                 .src_port = orig.src_port,
                 .dst_port = orig.dst_port};

  store(&orig, &to);
  store(&xlat, &from);

  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";
