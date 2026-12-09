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

// attribute_sender credits key to the current task — but only when the skb
// belongs to a userspace socket. Kernel-generated packets (ICMP echo replies
// and errors, forwarded tunnel traffic) are sent from softirq, which runs on
// whatever task the CPU interrupted: crediting that task would hand the bytes
// to an unrelated process or cgroup. Those rows carry no pid/comm/cgroup.
// Kernels without sk_kern_sock (<4.19) keep the old always-attribute rule.
static inline __attribute__((always_inline)) void
attribute_sender(struct sk_buff *skb, statkey *key) {
  struct sock *sk = BPF_CORE_READ(skb, sk);
  if (!sk) {
    return;
  }

  if (bpf_core_field_exists(sk->sk_kern_sock) &&
      BPF_CORE_READ_BITFIELD_PROBED(sk, sk_kern_sock)) {
    return;
  }

  pid_t pid = bpf_get_current_pid_tgid() >> 32;
  key->pid = pid;
  if (pid > 0) {
    bpf_get_current_comm(&key->comm, sizeof(key->comm));
  }
  key->cgroupid = get_current_cgroup_id();
}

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
sniff_tcp_sendmsg(void *ctx, struct msghdr *msg, size_t size,
                  const statkey *key) {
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

  if (!l7_store(&fk, buf, peek, IPPROTO_TCP, (__u32)size)) {
    return;
  }

  // Copy the hello out: a ClientHello for its SNI (--resolve), or a local
  // server's ServerHello (--tls).
  __u32 zero = 0;
  struct dns_copy *c = bpf_map_lookup_elem(&dns_scratch, &zero);
  if (!c) {
    return;
  }
  __u32 len = seg > TLS_HELLO_MAX - 1 ? TLS_HELLO_MAX - 1 : (__u32)seg;
  len = copy_len_bound(len);
  if (len < L7_PEEK_LEN || bpf_probe_read_user(c->msg, len, base + off) != 0) {
    return;
  }
  c->ev.off = 0;
  c->ev.len = (__u16)len;
  c->ev.kind = NAME_EV_TLS;
  c->ev.fk = fk;
  bpf_perf_event_output(ctx, &dns_events, BPF_F_CURRENT_CPU, c,
                        sizeof(c->ev) + len);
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

// record_srtt stores sk's smoothed RTT for key's flow (flow_rtt, shared with
// the packet modes). tcp_sock.srtt_us is kept left-shifted by 3 (RFC 6298
// fixed point). key is in the counted row's orientation (send: src = local,
// receive: src = remote), so each row finds its own entry.
static inline __attribute__((always_inline)) void
record_srtt(struct sock *sk, const statkey *key) {
  rtt_store(key, BPF_CORE_READ((struct tcp_sock *)sk, srtt_us) >> 3);
}


// dns_track_skb feeds a UDP port-53 datagram's header to dns_track, and
// under --resolve its message to dns_events. Linear data only, as in
// detect_and_cache_l7_skb.
static inline __attribute__((always_inline)) void
dns_track_skb(void *ctx, struct sk_buff *skb, const statkey *key) {
  if (key->src_port != DNS_PORT && key->dst_port != DNS_PORT) {
    return;
  }

  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  __u32 off = (__u32)BPF_CORE_READ(skb, transport_header) +
              (__u32)sizeof(struct udphdr);
  __u8 hdr[DNS_HDR_LEN];
  if (off + DNS_HDR_LEN > (__u32)BPF_CORE_READ(skb, tail) ||
      bpf_probe_read_kernel(hdr, DNS_HDR_LEN, head + off) != 0) {
    return;
  }

  dns_track(key, hdr);

  if (!dns_has_answers(key, hdr)) {
    return;
  }
  __u32 zero = 0;
  struct dns_copy *c = bpf_map_lookup_elem(&dns_scratch, &zero);
  if (!c) {
    return;
  }
  __u32 len = (__u32)BPF_CORE_READ(skb, tail) - off;
  if (len > DNS_MSG_MAX) {
    len = DNS_MSG_MAX;
  }
  len = copy_len_bound(len);
  if (len < DNS_HDR_LEN ||
      bpf_probe_read_kernel(c->msg, len, head + off) != 0) {
    return;
  }
  c->ev.off = 0;
  c->ev.len = (__u16)len;
  c->ev.kind = NAME_EV_DNS;
  __builtin_memset(&c->ev.fk, 0, sizeof(c->ev.fk));
  bpf_perf_event_output(ctx, &dns_events, BPF_F_CURRENT_CPU, c,
                        sizeof(c->ev) + len);
}

// stash_tcp_send builds the send-side key for sk and parks it in
// tcp_send_inflight for tcp_sendmsg_ret. False when sk is not IPv4/IPv6.
static inline __attribute__((always_inline)) bool
stash_tcp_send(struct sock *sk, statkey *key) {
  __builtin_memset(key, 0, sizeof(*key));

  __u64 tid = bpf_get_current_pid_tgid();
  pid_t pid = tid >> 32;

  // Drop any stash a missed return left behind, so the kretprobe of a call
  // that bails out below cannot count it against the old flow.
  bpf_map_delete_elem(&tcp_send_inflight, &tid);

  if (!process_tcp(false, sk, key, pid))
    return false;

  if (pid > 0) {
    bpf_get_current_comm(&key->comm, sizeof(key->comm));
  }
  key->cgroupid = get_current_cgroup_id();
  key->netns = sk_netns(sk);
  key->dir = DIR_OUT;

  bpf_map_update_elem(&tcp_send_inflight, &tid, key, BPF_ANY);
  return true;
}

// Entry: build the flow key and sniff L7 from the user buffer, which is only
// readable here. Bytes are counted on return: `size` is what was asked for,
// not what was queued — a non-blocking socket with a full send buffer
// returns -EAGAIN, and counting `size` per retry overstated a 1.4 MB
// transfer as 24 GB.
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
  statkey key;
  if (!stash_tcp_send(sk, &key))
    return 0;

  sniff_tcp_sendmsg(ctx, msg, size, &key);
  record_srtt(sk, &key);

  return 0;
}

// Before 6.5, sendfile() and splice() to a TCP socket go through
// tcp_sendpage, never tcp_sendmsg (6.5 routed them through tcp_sendmsg with
// MSG_SPLICE_PAGES and removed it); without this a static-file server's
// output was invisible. Its return is counted by tcp_sendmsg_ret as well.
// Attached only where the symbol exists. The data is page-cache pages, so
// there is no user buffer to sniff.
SEC("kprobe/tcp_sendpage")
int BPF_KPROBE(tcp_sendpage, struct sock *sk) {
  statkey key;
  if (stash_tcp_send(sk, &key)) {
    record_srtt(sk, &key);
  }

  return 0;
}

// Return: count the bytes tcp_sendmsg (or tcp_sendpage) actually queued.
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

  key.netns = sk_netns(sk);
  key.dir = DIR_IN;
  update_val(&key, consumed);
  record_srtt(sk, &key);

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

  key.netns = net_inum(net);
  key.dir = DIR_OUT;
  update_val(&key, msglen);

  __u16 th_off = BPF_CORE_READ(skb, transport_header);
  detect_and_cache_l7_skb(ctx, skb, (__u32)th_off + (__u32)sizeof(struct udphdr),
                          &key);
  dns_track_skb(ctx, skb, &key);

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

  key.netns = sk_netns(sk);
  key.dir = DIR_OUT;
  update_val(&key, msglen);

  __u16 th_off = BPF_CORE_READ(skb, transport_header);
  detect_and_cache_l7_skb(ctx, skb, (__u32)th_off + (__u32)sizeof(struct udphdr),
                          &key);
  dns_track_skb(ctx, skb, &key);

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

  key.netns = sk_netns(sk);
  key.dir = DIR_IN;
  update_val(&key, len);

  __u16 th_off = BPF_CORE_READ(skb, transport_header);
  detect_and_cache_l7_skb(ctx, skb, (__u32)th_off + (__u32)sizeof(struct udphdr),
                          &key);
  dns_track_skb(ctx, skb, &key);

  return 0;
}

SEC("kprobe/icmp_rcv")
int BPF_KPROBE(icmp_rcv, struct sk_buff *skb) {
  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  // Softirq: the current task is whatever the CPU interrupted, so no
  // pid/comm/cgroup (see attribute_sender).
  size_t msglen = process_icmp4(skb, &key, 0);
  if (unlikely(msglen == 0))
    return 0;

  key.netns = skb_netns(skb);
  key.dir = DIR_IN;
  update_val(&key, msglen);

  return 0;
}

SEC("kprobe/icmpv6_rcv")
int BPF_KPROBE(icmpv6_rcv, struct sk_buff *skb) {
  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  // Softirq: the current task is whatever the CPU interrupted, so no
  // pid/comm/cgroup (see attribute_sender).
  size_t msglen = process_icmp6(skb, &key, 0);
  if (unlikely(msglen == 0))
    return 0;

  key.netns = skb_netns(skb);
  key.dir = DIR_IN;
  update_val(&key, msglen);

  return 0;
}

// ESP/AH/GRE/OSPF send (v4). TCP/UDP/ICMP have their own kprobes.
SEC("kprobe/ip_local_out")
int BPF_KPROBE(ip_local_out, struct net *net, struct sock *sk,
               struct sk_buff *skb) {
  if (unlikely(!skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  size_t msglen = process_l4_skb(skb, &key, ETH_P_IP, false);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(ctx, skb, ETH_P_IP);
    return 0;
  }

  attribute_sender(skb, &key);

  key.netns = net_inum(net);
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

  size_t msglen = process_l4_skb(skb, &key, ETH_P_IPV6, false);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(ctx, skb, ETH_P_IPV6);
    return 0;
  }

  attribute_sender(skb, &key);

  key.netns = net_inum(net);
  key.dir = DIR_OUT;
  update_val(&key, msglen);

  return 0;
}

// ICMP send (v4). ip_local_out cannot see it: ping, raw sockets and the
// kernel's own echo replies and errors all go ip_push_pending_frames →
// ip_send_skb → ip_local_out inside ip_output.c, where that chain is inlined
// and no kprobe fires. ip_output is reached only through dst_output's
// function pointer, so it always fires, with tot_len already set.
// Forwarded packets also pass here but carry no socket; they are skipped so
// routed ICMP is not counted as sent.
SEC("kprobe/ip_output")
int BPF_KPROBE(ip_output, struct net *net, struct sock *sk,
               struct sk_buff *skb) {
  if (unlikely(!skb) || !BPF_CORE_READ(skb, sk)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  size_t msglen = process_l4_skb(skb, &key, ETH_P_IP, true);
  if (msglen == 0) {
    return 0;
  }

  attribute_sender(skb, &key);

  key.netns = net_inum(net);
  key.dir = DIR_OUT;
  update_val(&key, msglen);

  return 0;
}

// ICMPv6 send. ip6_output rather than ip6_local_out: neighbour discovery
// (ndisc_send_skb) calls dst_output directly and skips ip6_local_out.
SEC("kprobe/ip6_output")
int BPF_KPROBE(ip6_output, struct net *net, struct sock *sk,
               struct sk_buff *skb) {
  if (unlikely(!skb) || !BPF_CORE_READ(skb, sk)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  size_t msglen = process_l4_skb(skb, &key, ETH_P_IPV6, true);
  if (msglen == 0) {
    return 0;
  }

  attribute_sender(skb, &key);

  key.netns = net_inum(net);
  key.dir = DIR_OUT;
  update_val(&key, msglen);

  return 0;
}

// ESP/AH/GRE/OSPF recv (v4). Pre-routing: counts transit on routers.
SEC("kprobe/ip_rcv")
int BPF_KPROBE(ip_rcv, struct sk_buff *skb, struct net_device *dev,
               struct packet_type *pt, struct net_device *orig_dev) {
  if (unlikely(!skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  size_t msglen = process_l4_skb(skb, &key, ETH_P_IP, false);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(ctx, skb, ETH_P_IP);
    return 0;
  }

  // Softirq, before any socket lookup: no pid/comm/cgroup to give.
  key.netns = skb_netns(skb);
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

  size_t msglen = process_l4_skb(skb, &key, ETH_P_IPV6, false);
  if (unlikely(msglen == 0)) {
    sniff_tcp_skb(ctx, skb, ETH_P_IPV6);
    return 0;
  }

  // Softirq, before any socket lookup: no pid/comm/cgroup to give.
  key.netns = skb_netns(skb);
  key.dir = DIR_IN;
  update_val(&key, msglen);

  return 0;
}

// TCP retransmissions counted under synthetic proto 253 (PROTO_TCP_RETX) so
// they appear as their own flow rows without colliding with regular TCP.
//
// The tcp:tcp_retransmit_skb tracepoint fires only once a retransmit went
// out, with skb already cut down to what was resent. A kprobe on
// tcp_retransmit_skb counted on entry instead: attempts that failed (-EBUSY
// while the original still sat in the host queue, which the timer retries)
// and the whole multi-segment skb when only `segs` of it were resent.
SEC("raw_tracepoint/tcp_retransmit_skb")
int tcp_retransmit_skb(struct bpf_raw_tracepoint_args *ctx) {
  struct sock *sk = (struct sock *)ctx->args[0];
  struct sk_buff *skb = (struct sk_buff *)ctx->args[1];
  if (unlikely(!sk || !skb)) {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  // Retransmits fire mostly from the RTO/TLP timers and ACK processing in
  // softirq, on whatever task the CPU interrupted: no pid/comm/cgroup (see
  // attribute_sender), or one flow's retransmits split across unrelated tasks.
  if (!process_tcp(false, sk, &key, 0)) {
    return 0;
  }
  key.proto = PROTO_TCP_RETX;

  __u32 skb_len = BPF_CORE_READ(skb, len);
  key.netns = sk_netns(sk);
  key.dir = DIR_OUT;
  update_val(&key, skb_len);

  return 0;
}

// Failed and reset TCP connections, from the socket state machine: a close
// from anything but an orderly teardown, with the kernel's error on the
// socket (or none, for a connect abandoned in SYN_SENT). Keyed local →
// remote; Go joins it onto the flow's rows, or shows it as a row of its own
// when no packet was counted (a refused or timed-out connect).
#define ECONNRESET 104
#define ENETUNREACH 101
#define ETIMEDOUT 110
#define ECONNREFUSED 111
#define EHOSTUNREACH 113

// Must match the connFail* constants in helpers.go.
#define CONN_FAIL_REFUSED 1
#define CONN_FAIL_RESET 2
#define CONN_FAIL_TIMEOUT 3
#define CONN_FAIL_HOST_UNREACH 4
#define CONN_FAIL_NET_UNREACH 5
#define CONN_FAIL_ABORTED 6 // closed during connect, no error
#define CONN_FAIL_OTHER 255

typedef struct connfail_t {
  __u32 netns;
  __u8 reason;
  __u8 dir; // DIR_OUT: we connected; DIR_IN: we accepted
  __u8 _pad[2];
} connfail;

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, flowkey);
  __type(value, connfail);
} conn_fail SEC(".maps");

// flow_role: which end of a TCP connection opened it, keyed local → remote
// and recorded on the handshake's ESTABLISHED transition: from SYN_SENT the
// local end is the client, from SYN_RECV (an accepted child) the server.
#define ROLE_CLIENT 1
#define ROLE_SERVER 2

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, flowkey);
  __type(value, __u8);
} flow_role SEC(".maps");

// Connect time: CLOSE → SYN_SENT stamps the socket in connect_start (inside
// tcp_v{4,6}_connect, before the source port is picked, so keyed by socket
// and not by tuple), and SYN_SENT → ESTABLISHED moves the elapsed time into
// flow_connect, keyed local → remote like flow_role. Unlike srtt it includes
// SYN retransmits: one lost SYN reads as ~1 s. Client side only: an accepted
// child socket is created at the final ACK, so its handshake is not timed.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384); // in-flight connects only
  __type(key, __u64);
  __type(value, __u64);
} connect_start SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, flowkey);
  __type(value, __u32);
} flow_connect SEC(".maps");

static inline __attribute__((always_inline)) __u8 conn_fail_reason(int err) {
  switch (err) {
  case 0:
    return CONN_FAIL_ABORTED;
  case ECONNREFUSED:
    return CONN_FAIL_REFUSED;
  case ECONNRESET:
    return CONN_FAIL_RESET;
  case ETIMEDOUT:
    return CONN_FAIL_TIMEOUT;
  case EHOSTUNREACH:
    return CONN_FAIL_HOST_UNREACH;
  case ENETUNREACH:
    return CONN_FAIL_NET_UNREACH;
  default:
    return CONN_FAIL_OTHER;
  }
}

SEC("tracepoint/sock/inet_sock_set_state")
int inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
  // The tracepoint is 4.16+; CO-RE folds the body away where it is missing,
  // so the rest of KProbes mode still loads there.
  if (!bpf_core_type_exists(struct trace_event_raw_inet_sock_set_state)) {
    return 0;
  }

  if (ctx->protocol != IPPROTO_TCP) {
    return 0;
  }
  int old = ctx->oldstate;
  struct sock *sk = (struct sock *)ctx->skaddr;
  __u64 skp = (__u64)sk;
  int err = 0;
  __u8 role = 0;
  __u32 connect_us = 0;

  if (ctx->newstate == TCP_SYN_SENT) {
    if (!aggregate_only) {
      __u64 now = bpf_ktime_get_ns();
      bpf_map_update_elem(&connect_start, &skp, &now, BPF_ANY);
    }
    return 0;
  }

  if (ctx->newstate == TCP_ESTABLISHED) {
    if (old == TCP_SYN_SENT) {
      role = ROLE_CLIENT;
      __u64 *start = bpf_map_lookup_elem(&connect_start, &skp);
      if (start) {
        __u64 d = (bpf_ktime_get_ns() - *start) / 1000;
        connect_us = d > 0xffffffff ? 0xffffffff : d;
        bpf_map_delete_elem(&connect_start, &skp);
      }
    } else if (old == TCP_SYN_RECV) {
      role = ROLE_SERVER;
    } else {
      return 0;
    }
  } else if (ctx->newstate == TCP_CLOSE) {
    if (old == TCP_LAST_ACK || old == TCP_TIME_WAIT || old == TCP_LISTEN ||
        old == TCP_CLOSE) {
      return 0;
    }
    if (old == TCP_SYN_SENT) {
      bpf_map_delete_elem(&connect_start, &skp);
    }
    err = BPF_CORE_READ(sk, sk_err);
    if (err == 0 && old != TCP_SYN_SENT) {
      return 0; // an ordinary close
    }
  } else {
    return 0;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));
  key.proto = IPPROTO_TCP;
  key.src_port = ctx->sport; // host order already
  key.dst_port = ctx->dport;
  // The address arrays are copied with probe_read: a memcpy would derive a
  // pointer into ctx, and the verifier refuses to dereference one.
  if (ctx->family == AF_INET) {
    __be32 a = 0;
    bpf_probe_read_kernel(&a, sizeof(a), ctx->saddr);
    MAP_V4_IN_V6(key.srcip, a);
    bpf_probe_read_kernel(&a, sizeof(a), ctx->daddr);
    MAP_V4_IN_V6(key.dstip, a);
  } else if (ctx->family == AF_INET6) {
    bpf_probe_read_kernel(&key.srcip, sizeof(key.srcip), ctx->saddr_v6);
    bpf_probe_read_kernel(&key.dstip, sizeof(key.dstip), ctx->daddr_v6);
  } else {
    return 0;
  }
  key.netns = sk_netns(sk);
  if (!annotate_ok(&key)) {
    return 0;
  }

  flowkey fk;
  flowkey_of(&key, &fk);
  if (role) {
    bpf_map_update_elem(&flow_role, &fk, &role, BPF_ANY);
    if (connect_us) {
      bpf_map_update_elem(&flow_connect, &fk, &connect_us, BPF_ANY);
    }
    return 0;
  }
  // Accepted side: still in SYN_RECV, or reset later on a flow the
  // ESTABLISHED transition recorded as ours to serve.
  __u8 *seen_role = bpf_map_lookup_elem(&flow_role, &fk);
  bool inbound =
      old == TCP_SYN_RECV || (seen_role && *seen_role == ROLE_SERVER);
  connfail cf = {
      .netns = key.netns,
      .reason = conn_fail_reason(err),
      .dir = inbound ? DIR_IN : DIR_OUT,
  };
  bpf_map_update_elem(&conn_fail, &fk, &cf, BPF_ANY);
  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";
