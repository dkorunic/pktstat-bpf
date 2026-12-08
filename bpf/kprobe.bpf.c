// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

//go:build ignore

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// kprobes lack skb-derived cgroup helper; use task-walk fallback.
#define PKTSTAT_NEEDS_CGROUP_HELPERS
#include "counter_common.h"

// Before 6.4 the iov_iter iovec pointer was named iov, not __iov.
struct iov_iter___pre64 {
  const struct iovec *iov;
} __attribute__((preserve_access_index));

// sniff_tcp_sendmsg sniffs L7 from the sender's own buffer. Outbound TCP
// payload lives in skb page fragments, out of reach of the linear-data
// sniff at ip_local_out, so this is the only place KProbes mode can see it.
// The kprobe runs in the sender's context, so the user pointer is readable;
// a read fault (page not resident) just leaves the flow for a later send.
// Only the first iovec segment is peeked. Skipped (CO-RE) on kernels
// without iov_iter.iter_type (<5.14).
//
// key comes from process_tcp(false, ...): src = local, the same orientation
// as the ip_local_out packet header, so both paths share one flowkey.
static __attribute__((noinline)) void
sniff_tcp_sendmsg(struct msghdr *msg, size_t size, const statkey *key) {
  if (size < L7_SHORT_PEEK_LEN ||
      !bpf_core_field_exists(msg->msg_iter.iter_type)) {
    return;
  }

  flowkey fk;
  if (!l7_flowkey(key, &fk)) {
    return;
  }

  __u8 type = BPF_CORE_READ(msg, msg_iter.iter_type);
  __u64 off = BPF_CORE_READ(msg, msg_iter.iov_offset);
  const __u8 *base;
  __u64 seg;

  if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
      type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
    // ubuf + iov_offset is the cursor; count is what remains.
    base = (const __u8 *)BPF_CORE_READ(msg, msg_iter.ubuf);
    seg = BPF_CORE_READ(msg, msg_iter.count);
  } else if (type == bpf_core_enum_value(enum iter_type, ITER_IOVEC)) {
    const struct iovec *iov;
    if (bpf_core_field_exists(msg->msg_iter.__iov)) {
      iov = BPF_CORE_READ(msg, msg_iter.__iov);
    } else {
      iov = BPF_CORE_READ((struct iov_iter___pre64 *)&msg->msg_iter, iov);
    }
    base = (const __u8 *)BPF_CORE_READ(iov, iov_base);
    __u64 len = BPF_CORE_READ(iov, iov_len);
    seg = len > off ? len - off : 0;
  } else {
    return;
  }

  if (seg > size) {
    seg = size;
  }

  __u32 peek = L7_PEEK_LEN;
  if (seg < L7_PEEK_LEN) {
    if (seg < L7_SHORT_PEEK_LEN) {
      return;
    }
    peek = L7_SHORT_PEEK_LEN;
  }

  __u8 buf[L7_PEEK_LEN] = {};
  if (bpf_probe_read_user(buf, peek, base + off) != 0) {
    return;
  }

  l7_store(&fk, buf, peek, IPPROTO_TCP);
}

// Thread id → flow key of an in-flight tcp_sendmsg, built by the entry probe
// for the return probe. The key, not the sock pointer: a stale pointer (from
// a call whose entry was missed) could be dereferenced after the socket was
// freed, while a stale key at worst credits bytes to that thread's previous
// flow. LRU: a return the kretprobe misses must not leak its slot.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, statkey);
} tcp_send_inflight SEC(".maps");

// Entry: build the flow key and sniff L7 from the user buffer, which is only
// readable here. Bytes are counted on return: `size` is what was asked for,
// not what was queued — a non-blocking socket with a full send buffer
// returns -EAGAIN, and counting `size` per retry overstated a 1.4 MB
// transfer as 24 GB.
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  if (!process_tcp(false, sk, &key, pid))
    return 0;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();
  key.dir = DIR_OUT;

  __u64 tid = bpf_get_current_pid_tgid();
  bpf_map_update_elem(&tcp_send_inflight, &tid, &key, BPF_ANY);

  sniff_tcp_sendmsg(msg, size, &key);

  return 0;
}

// Return: count the bytes tcp_sendmsg actually queued.
SEC("kretprobe/tcp_sendmsg")
int BPF_KRETPROBE(tcp_sendmsg_ret, int ret) {
  __u64 tid = bpf_get_current_pid_tgid();
  statkey *stashed = bpf_map_lookup_elem(&tcp_send_inflight, &tid);
  if (!stashed) {
    return 0;
  }

  // Copy before delete: the map value is freed with its slot.
  statkey key = *stashed;
  bpf_map_delete_elem(&tcp_send_inflight, &tid);

  if (ret > 0) {
    update_val(&key, (size_t)ret);
  }

  return 0;
}

// Socket → tcp_sock.copied_seq as of the previous tcp_cleanup_rbuf.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, __u64);
  __type(value, __u32);
} tcp_rcv_seq SEC(".maps");

// Receive bytes are the advance of copied_seq since the last call, not the
// `copied` argument: tcp_recvmsg calls this once per wait with the running
// total (MSG_WAITALL across five 1000-byte segments counted 15000), and
// MSG_PEEK passes bytes it never consumed. copied_seq moves only on real
// consumption, so the delta is exact for every caller (recvmsg, read_sock,
// splice). Capped at `copied` so a stale entry for a reused sk address can
// never inflate a count; a socket seen for the first time uses `copied`.
SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(tcp_cleanup_rbuf, struct sock *sk, int copied) {
  if (unlikely(copied <= 0)) {
    return 0;
  }

  __u32 seq = BPF_CORE_READ((struct tcp_sock *)sk, copied_seq);
  __u64 skp = (__u64)sk;
  __u32 consumed = (__u32)copied;

  __u32 *last = bpf_map_lookup_elem(&tcp_rcv_seq, &skp);
  if (last) {
    __u32 delta = seq - *last; // u32 wrap is the sequence-space wrap
    *last = seq;
    if (delta < consumed) {
      consumed = delta;
    }
  } else {
    // First sight: bound by what the socket has consumed since it opened
    // (rcv_nxt - bytes_received is the first payload sequence number), so
    // a leading MSG_PEEK — nothing consumed yet — counts nothing.
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    if (bpf_core_field_exists(tp->bytes_received)) {
      __u32 start =
          BPF_CORE_READ(tp, rcv_nxt) - (__u32)BPF_CORE_READ(tp, bytes_received);
      __u32 total = seq - start;
      if (total < consumed) {
        consumed = total;
      }
    }
    bpf_map_update_elem(&tcp_rcv_seq, &skp, &seq, BPF_ANY);
  }

  if (consumed == 0) {
    return 0; // MSG_PEEK, or a repeat call with nothing new
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  if (!process_tcp(true, sk, &key, pid))
    return 0;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_IN;
  update_val(&key, consumed);

  return 0;
}

SEC("kprobe/ip_send_skb")
int BPF_KPROBE(ip_send_skb, struct net *net, struct sk_buff *skb) {
  struct iphdr *iphdr = (struct iphdr *)(BPF_CORE_READ(skb, head) +
                                         BPF_CORE_READ(skb, network_header));
  if (BPF_CORE_READ(iphdr, protocol) != IPPROTO_UDP) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_udp_send(skb, &key, pid, ETH_P_IP);
  if (unlikely(msglen == 0))
    return 0;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_OUT;
  update_val(&key, msglen);

  __u16 th_off = BPF_CORE_READ(skb, transport_header);
  detect_and_cache_l7_skb(skb, (__u32)th_off + (__u32)sizeof(struct udphdr),
                          &key);

  return 0;
}

SEC("kprobe/ip6_send_skb")
int BPF_KPROBE(ip6_send_skb, struct sk_buff *skb) {
  // Use sk_protocol; ip6hdr->nexthdr would miss UDP behind ext headers.
  struct sock *sk = BPF_CORE_READ(skb, sk);
  if (!sk || BPF_CORE_READ(sk, sk_protocol) != IPPROTO_UDP) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_udp_send(skb, &key, pid, ETH_P_IPV6);
  if (unlikely(msglen == 0))
    return 0;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_OUT;
  update_val(&key, msglen);

  __u16 th_off = BPF_CORE_READ(skb, transport_header);
  detect_and_cache_l7_skb(skb, (__u32)th_off + (__u32)sizeof(struct udphdr),
                          &key);

  return 0;
}

SEC("kprobe/skb_consume_udp")
int BPF_KPROBE(skb_consume_udp, struct sock *sk, struct sk_buff *skb, int len) {
  if (unlikely(len <= 0)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  if (!process_udp_recv(true, skb, &key, pid,
                        bpf_ntohs(BPF_CORE_READ(skb, protocol)), NULL))
    return 0;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_IN;
  update_val(&key, len);

  __u16 th_off = BPF_CORE_READ(skb, transport_header);
  detect_and_cache_l7_skb(skb, (__u32)th_off + (__u32)sizeof(struct udphdr),
                          &key);

  return 0;
}

// transport_header points at the triggering TCP/UDP, not the ICMP being
// emitted — read IPs from iphdr and take type/code from kprobe args.
SEC("kprobe/__icmp_send")
int BPF_KPROBE(__icmp_send, struct sk_buff *skb, __u8 type, __u8 code,
               __be32 info, const struct ip_options *opt) {
  struct iphdr *iphdr = (struct iphdr *)(BPF_CORE_READ(skb, head) +
                                         BPF_CORE_READ(skb, network_header));

  __u16 ihl_raw = (__u16)BPF_CORE_READ_BITFIELD_PROBED(iphdr, ihl);
  if (unlikely(ihl_raw < 5)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  // iphdr is src=peer/dst=us; ICMP error flips that — peer→dst, us→src.
  __be32 ip4_remote = BPF_CORE_READ(iphdr, saddr);
  __be32 ip4_local = BPF_CORE_READ(iphdr, daddr);
  MAP_V4_IN_V6(key.srcip, ip4_local);
  MAP_V4_IN_V6(key.dstip, ip4_remote);

  key.proto = IPPROTO_ICMP;
  // ICMP has no ports; stash type/code in the port slots.
  key.src_port = type;
  key.dst_port = code;

  pid_t pid = bpf_get_current_pid_tgid() >> 32;
  key.pid = pid;
  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  // RFC 792: 8B ICMP hdr + orig IP hdr + up to 8 data bytes.
  __u16 tot_len = bpf_ntohs(BPF_CORE_READ(iphdr, tot_len));
  __u16 ihl_bytes = ihl_raw * 4;
  __u16 payload = (ihl_bytes <= tot_len) ? (tot_len - ihl_bytes) : 0;
  size_t msglen =
      sizeof(struct icmphdr) + ihl_bytes + (payload > 8 ? 8 : payload);

  key.dir = DIR_OUT;
  update_val(&key, msglen);

  return 0;
}

// See __icmp_send for the rationale on skipping process_icmp6().
SEC("kprobe/icmp6_send")
int BPF_KPROBE(icmp6_send, struct sk_buff *skb, __u8 type, __u8 code,
               __u32 info) {
  struct ipv6hdr *iphdr =
      (struct ipv6hdr *)(BPF_CORE_READ(skb, head) +
                         BPF_CORE_READ(skb, network_header));

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  // iphdr has src=peer, dst=us; flip for the ICMPv6 error we emit.
  BPF_CORE_READ_INTO(&key.dstip, iphdr, saddr);
  BPF_CORE_READ_INTO(&key.srcip, iphdr, daddr);

  key.proto = IPPROTO_ICMPV6;
  // ICMP has no ports; stash type/code in the port slots.
  key.src_port = type;
  key.dst_port = code;

  pid_t pid = bpf_get_current_pid_tgid() >> 32;
  key.pid = pid;
  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  // RFC 4443: 8B ICMPv6 hdr + orig packet, capped at min-MTU body (1232).
  __u16 payload_len = bpf_ntohs(BPF_CORE_READ(iphdr, payload_len));
  __u32 orig_len = (__u32)sizeof(struct ipv6hdr) + payload_len;
  __u32 max_body =
      1280U - (__u32)sizeof(struct ipv6hdr) - (__u32)sizeof(struct icmp6hdr);
  __u32 body = orig_len < max_body ? orig_len : max_body;
  size_t msglen = sizeof(struct icmp6hdr) + body;

  key.dir = DIR_OUT;
  update_val(&key, msglen);

  return 0;
}

SEC("kprobe/icmp_rcv")
int BPF_KPROBE(icmp_rcv, struct sk_buff *skb) {
  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_icmp4(skb, &key, pid);
  if (unlikely(msglen == 0))
    return 0;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_IN;
  update_val(&key, msglen);

  return 0;
}

SEC("kprobe/icmpv6_rcv")
int BPF_KPROBE(icmpv6_rcv, struct sk_buff *skb) {
  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_icmp6(skb, &key, pid);
  if (unlikely(msglen == 0))
    return 0;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_IN;
  update_val(&key, msglen);

  return 0;
}

// ESP/AH/GRE/OSPF send (v4). Skips TCP/UDP/ICMP — those have own kprobes.
SEC("kprobe/ip_local_out")
int BPF_KPROBE(ip_local_out, struct net *net, struct sock *sk,
               struct sk_buff *skb) {
  if (unlikely(!skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_l4_skb(skb, &key, pid, ETH_P_IP);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(skb, ETH_P_IP);
    return 0;
  }

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_OUT;
  update_val(&key, msglen);

  return 0;
}

// ESP/AH/GRE/OSPF send path (v6).
SEC("kprobe/ip6_local_out")
int BPF_KPROBE(ip6_local_out, struct net *net, struct sock *sk,
               struct sk_buff *skb) {
  if (unlikely(!skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_l4_skb(skb, &key, pid, ETH_P_IPV6);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(skb, ETH_P_IPV6);
    return 0;
  }

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_OUT;
  update_val(&key, msglen);

  return 0;
}

// ESP/AH/GRE/OSPF recv (v4). Pre-routing: counts transit on routers.
// PID/comm typically 0/swapper (softirq context).
SEC("kprobe/ip_rcv")
int BPF_KPROBE(ip_rcv, struct sk_buff *skb, struct net_device *dev,
               struct packet_type *pt, struct net_device *orig_dev) {
  if (unlikely(!skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_l4_skb(skb, &key, pid, ETH_P_IP);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(skb, ETH_P_IP);
    return 0;
  }

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_IN;
  update_val(&key, msglen);

  return 0;
}

// ESP/AH/GRE/OSPF receive path (v6).
SEC("kprobe/ipv6_rcv")
int BPF_KPROBE(ipv6_rcv, struct sk_buff *skb, struct net_device *dev,
               struct packet_type *pt, struct net_device *orig_dev) {
  if (unlikely(!skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  size_t msglen = process_l4_skb(skb, &key, pid, ETH_P_IPV6);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(skb, ETH_P_IPV6);
    return 0;
  }

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  key.dir = DIR_IN;
  update_val(&key, msglen);

  return 0;
}

// TCP retransmissions counted under synthetic proto 253 (PROTO_TCP_RETX) so
// they appear as their own flow rows without colliding with regular TCP.
SEC("kprobe/tcp_retransmit_skb")
int BPF_KPROBE(tcp_retransmit_skb, struct sock *sk, struct sk_buff *skb) {
  if (unlikely(!sk || !skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  pid_t pid = bpf_get_current_pid_tgid() >> 32;

  if (!process_tcp(false, sk, &key, pid)) {
    return 0;
  }
  key.proto = PROTO_TCP_RETX;

  if (pid > 0) {
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
  }
  key.cgroupid = get_current_cgroup_id();

  __u32 skb_len = BPF_CORE_READ(skb, len);
  key.dir = DIR_OUT;
  update_val(&key, skb_len);

  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";
