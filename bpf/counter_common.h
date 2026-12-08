// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

//go:build ignore

#pragma once

#include "cgroup.h"
#include "counter.h"

typedef struct statkey_t {
  struct in6_addr srcip;
  struct in6_addr dstip;
  __u64 cgroupid;
  char comm[TASK_COMM_LEN];
  pid_t pid;
  __u16 src_port;
  __u16 dst_port;
  __u8 proto;
  __u8 dir; // DIR_IN / DIR_OUT; occupies former tail padding, size unchanged
  // Network namespace inode (KProbes, cgroup, drops; 0 in TC/XDP, whose
  // interface fixes it). Also in former tail padding: the key stays 72 bytes.
  __u32 netns;
} statkey;
// In the drops program `pid` carries the skb_drop_reason instead: kfree_skb
// runs in whatever context freed the packet, so a pid would be meaningless.

typedef struct statvalue_t {
  __u64 packets;
  __u64 bytes;
  // Union of the TCP flags seen (FIN 0x01 … CWR 0x80) in packet modes. Per
  // CPU like the counters; userspace ORs the slots. 0 for KProbes, which
  // sees sockets rather than segments.
  __u8 tcp_flags;
  __u8 _pad[7];
} statvalue;

// Per-CPU slots avoid cross-CPU atomic contention; userspace sums on read.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, statkey);
  __type(value, statvalue);
} pkt_count SEC(".maps");

// Grand totals: a single per-CPU slot pair, summed by userspace like
// pkt_count. Deliberately an ARRAY rather than an LRU hash — it can never
// evict, so --aggregate reports the true byte count even while flow churn is
// evicting per-flow rows out of pkt_count.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, statvalue);
} total_count SEC(".maps");

// Patched at load time from --aggregate (grand total only; --aggregate-by
// still needs the per-flow rows). When set, the verifier folds away every
// per-flow write — the pkt_count hash update and the L7 sniffer — leaving
// just the total_count bump.
volatile const __u8 aggregate_only = 0;

// Load-time flow filter, patched from --host/--port/--proto. It must agree
// with the userland predicate (flowFilterSpec.match in output.go), which is
// what the unit tests exercise. filter_enabled == 0 folds every check away.
//
// Applied in update_val *before* the total_count bump, so a filtered
// --aggregate keeps the eviction-proof totals-only fast path, and in both L7
// cachers, so filtered-out flows create no flow_app_proto entries either.
typedef struct filter_net_t {
  __u32 addr[4]; // in6_addr byte layout (IPv4 as ::ffff:a.b.c.d), pre-masked
  __u32 mask[4];
} filter_net;

volatile const __u8 filter_enabled = 0;
volatile const __u8 filter_ports_on = 0;
volatile const __u8 filter_protos_on = 0;
volatile const __u32 filter_nets_cnt = 0;
volatile const filter_net filter_nets[FILTER_MAX_NETS] = {};
volatile const __u64 filter_ports[FILTER_PORT_WORDS] = {};
volatile const __u64 filter_protos[FILTER_PROTO_WORDS] = {};
volatile const __u32 filter_netns_cnt = 0;
volatile const __u32 filter_netns[FILTER_MAX_NETNS] = {};

// --mark mark[/mask]: skb->mark filter for TC, cgroup and drops. Checked at
// program entry, before anything is counted; mask 0 means off.
volatile const __u32 filter_mark = 0;
volatile const __u32 filter_mark_mask = 0;

static inline __attribute__((always_inline)) bool mark_ok(__u32 mark) {
  return filter_mark_mask == 0 || (mark & filter_mark_mask) == filter_mark;
}

static inline __attribute__((always_inline)) bool
addr_in_net(const struct in6_addr *a, __u32 i) {
  return (a->in6_u.u6_addr32[0] & filter_nets[i].mask[0]) ==
             filter_nets[i].addr[0] &&
         (a->in6_u.u6_addr32[1] & filter_nets[i].mask[1]) ==
             filter_nets[i].addr[1] &&
         (a->in6_u.u6_addr32[2] & filter_nets[i].mask[2]) ==
             filter_nets[i].addr[2] &&
         (a->in6_u.u6_addr32[3] & filter_nets[i].mask[3]) ==
             filter_nets[i].addr[3];
}

// filter_match reports whether key passes the filter: every enabled part
// must match (AND), and within a part any entry may (OR). Ports only count
// for TCP/UDP — other protocols pack metadata into the port fields.
//
// noinline keeps one copy per program instead of one per update_val /
// detect_and_cache_l7 call site; key is always a stack pointer, which may
// cross a BPF-to-BPF call (packet pointers may not).
static __attribute__((noinline)) bool filter_match(const statkey *key) {
  if (filter_protos_on &&
      !(filter_protos[key->proto >> 6] & (1ULL << (key->proto & 63)))) {
    return false;
  }

  if (filter_ports_on) {
    if (key->proto != IPPROTO_TCP && key->proto != IPPROTO_UDP &&
        key->proto != PROTO_TCP_RETX) {
      return false;
    }
    __u16 sp = key->src_port, dp = key->dst_port;
    if (!(filter_ports[sp >> 6] & (1ULL << (sp & 63))) &&
        !(filter_ports[dp >> 6] & (1ULL << (dp & 63)))) {
      return false;
    }
  }

  if (filter_netns_cnt) {
    bool hit = false;
#pragma unroll
    for (__u32 i = 0; i < FILTER_MAX_NETNS; i++) {
      if (i < filter_netns_cnt && key->netns == filter_netns[i]) {
        hit = true;
      }
    }
    if (!hit) {
      return false;
    }
  }

  if (filter_nets_cnt) {
    // L2 rows carry MACs, not addresses: no host/net can match them.
    if (key->proto == PROTO_L2_FAKE) {
      return false;
    }
#pragma unroll
    for (__u32 i = 0; i < FILTER_MAX_NETS; i++) {
      if (i >= filter_nets_cnt) {
        return false;
      }
      if (addr_in_net(&key->srcip, i) || addr_in_net(&key->dstip, i)) {
        return true;
      }
    }
    return false;
  }

  return true;
}

// 5-tuple flow key (no PID/cgroup — flow-scoped). Explicit pad keeps layout stable.
typedef struct flowkey_t {
  struct in6_addr srcip;
  struct in6_addr dstip;
  __u16 src_port;
  __u16 dst_port;
  __u8  proto;
  __u8  _pad[3];
} flowkey;

// L7 app-proto cache per 5-tuple. Non-per-CPU: one canonical answer per flow.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, flowkey);
  __type(value, __u8);
} flow_app_proto SEC(".maps");

typedef struct sockinfo_t {
  __u8 comm[TASK_COMM_LEN];
  pid_t pid;
  __u32 netns;
} sockinfo;

// Patched at load time; verifier folds the v1/v2 branch.
#ifdef PKTSTAT_NEEDS_CGROUP_HELPERS
volatile const __u64 cgrpfs_magic = 0;
#endif

// Network namespace inode numbers, as `ls -i /proc/<pid>/ns/net` shows them.
static inline __attribute__((always_inline)) __u32 net_inum(struct net *net) {
  return BPF_CORE_READ(net, ns.inum);
}

static inline __attribute__((always_inline)) __u32 sk_netns(struct sock *sk) {
  return BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
}

// The device's namespace, else the socket's: skb->dev is still unset on the
// early send path (ip_local_out), where the owning socket decides.
static inline __attribute__((always_inline)) __u32
skb_netns(struct sk_buff *skb) {
  __u32 ns = BPF_CORE_READ(skb, dev, nd_net.net, ns.inum);
  if (ns == 0) {
    struct sock *sk = BPF_CORE_READ(skb, sk);
    if (sk) {
      ns = sk_netns(sk);
    }
  }
  return ns;
}

// V4MAPPED prefix: ::ffff:a.b.c.d
static const __u8 ip4in6[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

// Map an IPv4 __be32 into the v4-in-v6 layout of an in6_addr.
#define MAP_V4_IN_V6(v6, v4be32)                                               \
  do {                                                                         \
    __builtin_memcpy((v6).s6_addr, ip4in6, sizeof(ip4in6));                    \
    __builtin_memcpy((v6).s6_addr + sizeof(ip4in6), &(v4be32),                 \
                     sizeof(v4be32));                                          \
  } while (0)

// Switch-case helper for ESP/AH/GRE/OSPF parsers in process_ip4/process_ip6.
#define CASE_PARSE(proto, parser)                                              \
  case proto: {                                                                \
    if ((parser)(transport, data_end, key) != OK) {                            \
      return NOK;                                                              \
    }                                                                          \
    break;                                                                     \
  }

// Runtime ARP toggle for process_eth. Patched via cilium/ebpf Variables
// before load; verifier folds the dispatch away when zero.
volatile const __u8 arp_enabled = 1;

// ESP: 32-bit SPI split across src_port (high 16) / dst_port (low 16).
static inline __attribute__((always_inline)) int
parse_esp(void *transport, void *data_end, statkey *key) {
  if (unlikely(transport + 8 > data_end)) {
    return NOK;
  }
  __u32 spi = bpf_ntohl(*(__be32 *)transport);
  key->src_port = (__u16)(spi >> 16);
  key->dst_port = (__u16)(spi & 0xFFFF);
  return OK;
}

// AH: SPI at offset 4. Same port-slot split as ESP.
static inline __attribute__((always_inline)) int
parse_ah(void *transport, void *data_end, statkey *key) {
  if (unlikely(transport + 12 > data_end)) {
    return NOK;
  }
  __u32 spi = bpf_ntohl(*(__be32 *)(transport + 4));
  key->src_port = (__u16)(spi >> 16);
  key->dst_port = (__u16)(spi & 0xFFFF);
  return OK;
}

// GRE base header only: src_port=inner-proto, dst_port=flags.
static inline __attribute__((always_inline)) int
parse_gre(void *transport, void *data_end, statkey *key) {
  if (unlikely(transport + 4 > data_end)) {
    return NOK;
  }
  __be16 flags = *(__be16 *)transport;
  __be16 proto = *(__be16 *)(transport + 2);
  key->src_port = bpf_ntohs(proto);
  key->dst_port = bpf_ntohs(flags);
  return OK;
}

// OSPF: src_port=type (1=Hello..5=LSAck), dst_port=version (2 or 3).
static inline __attribute__((always_inline)) int
parse_ospf(void *transport, void *data_end, statkey *key) {
  if (unlikely(transport + 2 > data_end)) {
    return NOK;
  }
  __u8 *o = transport;
  key->src_port = o[1];
  key->dst_port = o[0];
  return OK;
}

// CRC-16/DNP (reflected poly 0xA6BC) one nibble at a time.
static const __u16 dnp3_crc_nib[16] = {
    0x0000, 0xB26B, 0x29AF, 0x9BC4, 0x535E, 0xE135, 0x7AF1, 0xC89A,
    0xA6BC, 0x14D7, 0x8F13, 0x3D78, 0xF5E2, 0x4789, 0xDC4D, 0x6E26,
};

// dnp3_crc is CRC-16/DNP (init 0, inverted) over a DNP3 link header's first
// 8 bytes. Table-driven on purpose: the bitwise form's `poly & -(crc & 1)`
// compiles to a jump per bit (BPF has no cmov), and 64 of them in a row
// exhaust the verifier's 1M-instruction budget. Loads indexed by `& 0xF` add
// no paths.
static inline __attribute__((always_inline)) __u16 dnp3_crc(const __u8 *buf) {
  __u16 crc = 0;
#pragma unroll
  for (int i = 0; i < 8; i++) {
    crc ^= buf[i];
    crc = (crc >> 4) ^ dnp3_crc_nib[crc & 0xF];
    crc = (crc >> 4) ^ dnp3_crc_nib[crc & 0xF];
  }
  return ~crc;
}

// iec104_type_ok reports whether t is an ASDU type IEC 60870-5-101/104
// defines (process info, system info and parameters, file transfer).
static inline __attribute__((always_inline)) bool iec104_type_ok(__u8 t) {
  return (t >= 1 && t <= 21) || (t >= 30 && t <= 40) || (t >= 45 && t <= 51) ||
         (t >= 58 && t <= 64) || t == 70 || (t >= 100 && t <= 107) ||
         (t >= 110 && t <= 113) || (t >= 120 && t <= 127);
}

// sniff_app_proto identifies HTTP, TLS, or QUIC from a pre-read L7 payload
// prefix. Pure logic over a fixed-size buffer — no memory access, no map
// calls. The caller is responsible for filling `buf` from packet payload
// (direct access in TC/XDP/CGroup-SKB) or kernel skb (bpf_probe_read_kernel
// in KProbes). Keep byte-identical with sniffAppProtoGo in sniff_test.go.
static inline __attribute__((always_inline)) __u8
sniff_app_proto(const __u8 *buf, __u32 peek_len, __u8 l4_proto) {
  if (unlikely(peek_len < 5)) {
    return APP_PROTO_UNKNOWN;
  }

  __u32 w = ((__u32)buf[0] << 24) | ((__u32)buf[1] << 16) |
            ((__u32)buf[2] << 8) | (__u32)buf[3];
  __u8 b4 = buf[4];

  // DNP3 (TCP or UDP 20000): link header 05 64, length >= 5, and the
  // CRC-16/DNP over its first 8 bytes stored LE at bytes 8-9.
  if (peek_len >= L7_PEEK_LEN && buf[0] == 0x05 && buf[1] == 0x64 &&
      buf[2] >= 5 &&
      dnp3_crc(buf) == (__u16)(buf[8] | ((__u16)buf[9] << 8))) {
    return APP_PROTO_DNP3;
  }

  if (l4_proto == IPPROTO_TCP) {
    switch (w) {
    case 0x47455420: // "GET "
    case 0x50555420: // "PUT "
    case 0x50524920: // "PRI "
      return APP_PROTO_HTTP;
    case 0x504F5354: // "POST"
      if (b4 == ' ') return APP_PROTO_HTTP;
      break;
    case 0x48454144: // "HEAD"
      if (b4 == ' ') return APP_PROTO_HTTP;
      break;
    case 0x4F505449: // "OPTI"
      if (b4 == 'O') return APP_PROTO_HTTP;
      break;
    case 0x44454C45: // "DELE"
      if (b4 == 'T') return APP_PROTO_HTTP;
      break;
    case 0x50415443: // "PATC"
      if (b4 == 'H') return APP_PROTO_HTTP;
      break;
    case 0x434F4E4E: // "CONN"
      if (b4 == 'E') return APP_PROTO_HTTP;
      break;
    case 0x54524143: // "TRAC"
      if (b4 == 'E') return APP_PROTO_HTTP;
      break;
    case 0x48545450: // "HTTP"
      if (b4 == '/') return APP_PROTO_HTTP;
      break;
    case 0x5353482D: // "SSH-" — SSH version banner (SSH-2.0-*, SSH-1.5-*, …)
      return APP_PROTO_SSH;
    }

    // TLS record: type ∈ {0x14..0x17}, major=0x03, minor ∈ {0x00..0x04}.
    if ((buf[0] == 0x14 || buf[0] == 0x15 || buf[0] == 0x16 ||
         buf[0] == 0x17) &&
        buf[1] == 0x03 && buf[2] <= 0x04) {
      return APP_PROTO_TLS;
    }

    // TPKT v3 (03 00) + COTP CR/CC (E0/D0) at byte 5: RDP or ISO-on-TCP.
    // Byte 11 is the first COTP parameter: S7comm and IEC 61850 MMS open
    // with TPDU-size / TSAP params (C0/C1/C2); RDP with a cookie ('C'),
    // rdpNegReq/Rsp (01..03) or none. Needs the full peek to tell them apart.
    if (buf[0] == 0x03 && buf[1] == 0x00 && peek_len >= L7_PEEK_LEN &&
        (buf[5] == 0xE0 || buf[5] == 0xD0)) {
      return (buf[11] >= 0xC0 && buf[11] <= 0xC2) ? APP_PROTO_ISOTSAP
                                                  : APP_PROTO_RDP;
    }

    // TPKT + COTP DT (02 F0 80) carrying S7comm (0x32, ROSCTR 1/2/3/7) or
    // S7comm-plus (0x72, version 1..3): PLC sessions live for days, so they
    // are usually first seen mid-stream, long after the CR.
    if (buf[0] == 0x03 && buf[1] == 0x00 && peek_len >= L7_PEEK_LEN &&
        buf[4] == 0x02 && buf[5] == 0xF0 && buf[6] == 0x80 &&
        ((buf[7] == 0x32 &&
          (buf[8] == 1 || buf[8] == 2 || buf[8] == 3 || buf[8] == 7)) ||
         (buf[7] == 0x72 && buf[8] >= 1 && buf[8] <= 3))) {
      return APP_PROTO_ISOTSAP;
    }

    // Memcached binary: magic 0x80/0x81, opcode <= 0x26 (std+SASL), data_type=0.
    if (peek_len >= 6 && (buf[0] == 0x80 || buf[0] == 0x81) &&
        buf[1] <= 0x26 && buf[5] == 0x00) {
      return APP_PROTO_MEMCACHED;
    }

    if (peek_len >= 8) {
      __u32 w2 = ((__u32)buf[4] << 24) | ((__u32)buf[5] << 16) |
                 ((__u32)buf[6] << 8) | (__u32)buf[7];

      // PostgreSQL: bytes[4:8] = v3.0 magic + len in [8, 16MiB), or SSL/GSS magic.
      if ((w2 == 0x00030000 && w > 7 && w < 0x01000000) ||
          w2 == 0x04D2162F || w2 == 0x04D2162E) {
        return APP_PROTO_POSTGRES;
      }

      // OPC UA binary: message type + chunk type ('F' final; MSG may also
      // be 'C'ontinued / 'A'borted) + LE u32 chunk size in [8, 16 MiB).
      __u32 t3 = w >> 8;
      __u32 sz = (__u32)b4 | ((__u32)buf[5] << 8) | ((__u32)buf[6] << 16);
      if (buf[7] == 0 && sz >= 8 &&
          (((t3 == 0x48454C || t3 == 0x41434B || t3 == 0x4F504E ||
             t3 == 0x434C4F || t3 == 0x455252 || t3 == 0x524845) &&
            buf[3] == 'F') || // HEL ACK OPN CLO ERR RHE
           (t3 == 0x4D5347 && // MSG
            (buf[3] == 'F' || buf[3] == 'C' || buf[3] == 'A')))) {
        return APP_PROTO_OPCUA;
      }

      // IEC 60870-5-104 I-frame: start 0x68, APDU length 10..253, I-format
      // control (bit 0 of octets 1 and 3 clear), a defined ASDU type, a
      // non-zero object count and cause of transmission 1..47. U/S frames
      // are 6 bytes, under the short peek, so only I-frames are seen.
      if (peek_len >= L7_PEEK_LEN && buf[0] == 0x68 && buf[1] >= 10 &&
          buf[1] <= 253 && !(buf[2] & 1) && !(b4 & 1) &&
          iec104_type_ok(buf[6]) && (buf[7] & 0x7F) && (buf[8] & 0x3F) >= 1 &&
          (buf[8] & 0x3F) <= 47) {
        return APP_PROTO_IEC104;
      }

      // MQTT CONNECT: 0x10 + rem-len<128 + name "MQTT" (v3.1.1/5.0) or "MQIsdp" (v3.1).
      if (buf[0] == 0x10 && (buf[1] & 0x80) == 0 && buf[2] == 0x00 &&
          b4 == 'M' && buf[5] == 'Q' &&
          ((buf[3] == 0x04 && buf[6] == 'T' && buf[7] == 'T') ||
           (buf[3] == 0x06 && buf[6] == 'I' && buf[7] == 's' && peek_len > 10 && buf[10] == 0x03))) {
        return APP_PROTO_MQTT;
      }
    }
  }

  if (l4_proto == IPPROTO_UDP) {
    // DTLS record: TLS content types, major=0xFE, minor=0xFF (1.0) or 0xFD (1.2).
    if ((buf[0] == 0x14 || buf[0] == 0x15 || buf[0] == 0x16 ||
         buf[0] == 0x17) &&
        buf[1] == 0xFE && (buf[2] == 0xFF || buf[2] == 0xFD)) {
      return APP_PROTO_TLS;
    }

    // QUIC long header form (bit 7) + RFC 9000 fixed bit (bit 6).
    if ((buf[0] & 0xC0) == 0xC0) {
      __u32 v = ((__u32)buf[1] << 24) | ((__u32)buf[2] << 16) |
                ((__u32)buf[3] << 8) | (__u32)buf[4];
      // v=1 QUICv1, 0x6B3343CF QUICv2, 0 = version-negotiation sentinel.
      if (v == 0x00000001 || v == 0x6B3343CF || v == 0x00000000) {
        return APP_PROTO_QUIC;
      }
    }

    // WireGuard: LE type 1/2/3 (handshake/response/cookie); type 4 excluded.
    if (w == 0x01000000 || w == 0x02000000 || w == 0x03000000) {
      return APP_PROTO_WIREGUARD;
    }
  }

  return APP_PROTO_UNKNOWN;
}

// l7_flowkey builds the flow_app_proto key for `key` and reports whether the
// flow still needs sniffing: not under --aggregate, not filtered out, and
// not cached yet (identified or UNKNOWN). After the first decisive sniff the
// per-packet cost is this one LRU_HASH lookup. That map is non-per-CPU, so
// hot flows share a cache line across cores — accepted: per-flow state is
// rare-write/heavy-read, and LRU_PERCPU_HASH would give per-CPU answers.
static inline __attribute__((always_inline)) bool
l7_flowkey(const statkey *key, flowkey *fk) {
  if (aggregate_only) {
    return false;
  }

  if (filter_enabled && !filter_match(key)) {
    return false;
  }

  __builtin_memset(fk, 0, sizeof(*fk));
  fk->srcip = key->srcip;
  fk->dstip = key->dstip;
  fk->src_port = key->src_port;
  fk->dst_port = key->dst_port;
  fk->proto = key->proto;

  return bpf_map_lookup_elem(&flow_app_proto, fk) == NULL;
}

// l7_store sniffs buf and caches the verdict. A short peek (< L7_PEEK_LEN)
// can confirm a signature but cannot rule one out, so its UNKNOWN is not
// cached: under BPF_NOEXIST the first write wins for the flow's lifetime.
static inline __attribute__((always_inline)) void
l7_store(const flowkey *fk, const __u8 *buf, __u32 peek_len, __u8 l4_proto) {
  __u8 app = sniff_app_proto(buf, peek_len, l4_proto);
  if (peek_len < L7_PEEK_LEN && app == APP_PROTO_UNKNOWN) {
    return;
  }

  // BPF_NOEXIST is safe: concurrent writers for one flow agree.
  bpf_map_update_elem(&flow_app_proto, fk, &app, BPF_NOEXIST);
}

// flowkey_of copies key's 5-tuple; the pad must stay zero (byte-wise keys).
static inline __attribute__((always_inline)) void
flowkey_of(const statkey *key, flowkey *fk) {
  __builtin_memset(fk, 0, sizeof(*fk));
  fk->srcip = key->srcip;
  fk->dstip = key->dstip;
  fk->src_port = key->src_port;
  fk->dst_port = key->dst_port;
  fk->proto = key->proto;
}

// annotate_ok gates every per-flow annotation map (RTT, DNS) like the L7
// cachers: nothing under --aggregate, nothing for filtered-out flows.
static inline __attribute__((always_inline)) bool
annotate_ok(const statkey *key) {
  return !aggregate_only && !(filter_enabled && !filter_match(key));
}

// Flow → smoothed TCP RTT in microseconds. A gauge: last writer wins, which
// is the freshest estimate. Written in the orientation of the row being
// counted; userspace falls back to the reverse key (TC ingress has no
// socket, so only the egress rows write).
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, flowkey);
  __type(value, __u32);
} flow_rtt SEC(".maps");

// rtt_store records srtt_us (already unscaled) for key's flow; 0 means the
// kernel has no sample yet. In-place store on a hit avoids an LRU update.
static inline __attribute__((always_inline)) void
rtt_store(const statkey *key, __u32 srtt_us) {
  if (srtt_us == 0 || !annotate_ok(key)) {
    return;
  }

  flowkey fk;
  flowkey_of(key, &fk);

  __u32 *cur = bpf_map_lookup_elem(&flow_rtt, &fk);
  if (cur) {
    if (*cur != srtt_us) {
      *cur = srtt_us;
    }
    return;
  }
  bpf_map_update_elem(&flow_rtt, &fk, &srtt_us, BPF_ANY);
}

// DNS over UDP: queries leave a timestamp in dns_pending, keyed by the
// client→server 5-tuple plus the DNS ID; the response consumes it and adds
// the latency and rcode to flow_dns under the same 5-tuple.
typedef struct dnskey_t {
  struct in6_addr srcip;
  struct in6_addr dstip;
  __u16 src_port;
  __u16 dst_port;
  __u16 id;
  __u8 proto;
  __u8 _pad;
} dnskey;

typedef struct dnsinfo_t {
  __u64 latency_sum_ns; // over `matched` responses
  __u32 responses;
  __u32 matched; // responses whose query was seen
  __u32 errors;  // responses with rcode != NOERROR
  __u8 rcode;    // of the latest response
  __u8 _pad[3];
} dnsinfo;

// Outstanding queries are short-lived; LRU sheds the unanswered ones.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, DNS_PENDING_ENTRIES);
  __type(key, dnskey);
  __type(value, __u64);
} dns_pending SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, flowkey);
  __type(value, dnsinfo);
} flow_dns SEC(".maps");

// dns_track handles one DNS message given its 12-byte header. Orientation
// comes from the ports, not the direction: the port-53 end is the server.
// That keeps one key for both directions in every mode — KProbes UDP rows
// are always remote→local, so a QR-based flip would not line up.
//
// noinline: called from both IP versions in every packet program; key and
// hdr are stack pointers, which may cross a BPF-to-BPF call.
static __attribute__((noinline)) void dns_track(const statkey *key,
                                                const __u8 *hdr) {
  if (!annotate_ok(key)) {
    return;
  }

  bool rev = key->src_port == DNS_PORT && key->dst_port != DNS_PORT;
  dnskey dk;
  __builtin_memset(&dk, 0, sizeof(dk));
  dk.srcip = rev ? key->dstip : key->srcip;
  dk.dstip = rev ? key->srcip : key->dstip;
  dk.src_port = rev ? key->dst_port : key->src_port;
  dk.dst_port = rev ? key->src_port : key->dst_port;
  dk.proto = key->proto;
  dk.id = ((__u16)hdr[0] << 8) | hdr[1];

  __u64 now = bpf_ktime_get_ns();
  if (!(hdr[2] & 0x80)) { // QR clear: query (a retry restarts the clock)
    bpf_map_update_elem(&dns_pending, &dk, &now, BPF_ANY);
    return;
  }

  __u64 latency = 0;
  __u64 *sent = bpf_map_lookup_elem(&dns_pending, &dk);
  if (sent) {
    latency = now > *sent ? now - *sent : 1;
    bpf_map_delete_elem(&dns_pending, &dk);
  }

  flowkey fk;
  __builtin_memset(&fk, 0, sizeof(fk));
  fk.srcip = dk.srcip;
  fk.dstip = dk.dstip;
  fk.src_port = dk.src_port;
  fk.dst_port = dk.dst_port;
  fk.proto = dk.proto;

  dnsinfo *di = bpf_map_lookup_elem(&flow_dns, &fk);
  if (!di) {
    dnsinfo zero = {};
    bpf_map_update_elem(&flow_dns, &fk, &zero, BPF_NOEXIST);
    di = bpf_map_lookup_elem(&flow_dns, &fk);
    if (!di) {
      return;
    }
  }

  __u8 rcode = hdr[3] & 0x0f;
  __sync_fetch_and_add(&di->responses, 1);
  if (rcode != 0) {
    __sync_fetch_and_add(&di->errors, 1);
  }
  if (latency) {
    __sync_fetch_and_add(&di->matched, 1);
    __sync_fetch_and_add(&di->latency_sum_ns, latency);
  }
  di->rcode = rcode;
}

// pkt_ctx carries what the L7 slow path needs through the always_inline
// parse chain. skb is NULL under XDP, which has no bpf_skb_load_bytes; the
// branch then folds away. data is the packet start that skb_load_bytes
// offsets are relative to (L2 under TC, L3 under cgroup_skb).
//
// netns goes into the key before the L7/DNS hooks run, so a --netns filter
// sees it there too; tcp_flags carries the parsed flags out to update_val.
typedef struct pkt_ctx_t {
  struct __sk_buff *skb;
  void *data;
  __u32 netns;
  __u8 tcp_flags;
} pkt_ctx;

// peek_payload copies len bytes at payload: direct access when linear,
// bpf_skb_load_bytes for fragments (TC/cgroup only; XDP has no skb).
// always_inline: packet pointers cannot cross a BPF-to-BPF call.
static inline __attribute__((always_inline)) bool
peek_payload(const pkt_ctx *pc, void *payload, void *data_end, __u8 *buf,
             __u32 len) {
  if (payload + len <= data_end) {
    __builtin_memcpy(buf, payload, len);
    return true;
  }
  return pc->skb &&
         bpf_skb_load_bytes(pc->skb, (__u32)(payload - pc->data), buf, len) ==
             0;
}

// dns_peek feeds a UDP port-53 datagram's header to dns_track. Bounded by
// the IP-declared length like detect_and_cache_l7, so padding never parses.
static inline __attribute__((always_inline)) void
dns_peek(const pkt_ctx *pc, void *transport, void *data_end, __u32 l4_len,
         const statkey *key) {
  if ((key->src_port != DNS_PORT && key->dst_port != DNS_PORT) ||
      l4_len < sizeof(struct udphdr) + DNS_HDR_LEN) {
    return;
  }

  __u8 hdr[DNS_HDR_LEN];
  if (peek_payload(pc, transport + sizeof(struct udphdr), data_end, hdr,
                   DNS_HDR_LEN)) {
    dns_track(key, hdr);
  }
}

// skb_record_srtt stores the RTT of the TCP socket that owns skb. Egress
// and cgroup_skb carry the socket; TC ingress runs before socket lookup, so
// skb->sk is NULL there and the reverse row's entry serves instead.
// CO-RE guard: bpf_tcp_sock needs 5.1, and cgroup mode loads on older.
static inline __attribute__((always_inline)) void
skb_record_srtt(struct __sk_buff *skb, const statkey *key) {
  if (key->proto != IPPROTO_TCP ||
      !bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_tcp_sock)) {
    return;
  }

  struct bpf_sock *sk = skb->sk;
  if (!sk) {
    return;
  }

  // The per-netns TCP control socket, which sends RSTs and TIME_WAIT ACKs
  // for other connections, is a full IPPROTO_TCP sock that bpf_tcp_sock
  // accepts, but SOCK_RAW: its srtt is junk shared by every flow it touches.
  sk = bpf_sk_fullsock(sk);
  if (!sk || sk->type != SOCK_STREAM) {
    return;
  }

  struct bpf_tcp_sock *tp = bpf_tcp_sock(sk);
  if (tp) {
    rtt_store(key, tp->srtt_us >> 3);
  }
}

// detect_and_cache_l7 fills flow_app_proto for the flow described by `key`.
// Called from process_ip4/process_ip6 in the TCP/UDP cases. `transport`
// points to the L4 header, `l4_hdr_len` is its length (TCP doff*4, UDP 8)
// and `l4_len` the L4 length the IP header declares (header + payload).
//
// The peek is bounded by l4_len, not data_end: data_end may include
// Ethernet padding, and sniffing padding could misfire (a 1-byte UDP 0x01
// padded with zeros reads as a WireGuard handshake).
//
// Direct packet access covers only the skb's linear data. A local socket's
// TCP payload, and anything crossing a veth, sits in page fragments past
// data_end, so TC/cgroup_skb fall back to bpf_skb_load_bytes, which reads
// fragments too. Taken only for flows not yet cached.
//
// Must remain always_inline: direct packet access (PTR_TO_PACKET /
// PTR_TO_PACKET_END) cannot cross BPF-to-BPF call boundaries in TC/XDP
// programs — the verifier loses the packet-pointer type information when
// those pointers are passed as arguments to a noinline sub-program.
static inline __attribute__((always_inline)) void
detect_and_cache_l7(const pkt_ctx *pc, void *transport, void *data_end,
                    __u8 l4_proto, __u32 l4_hdr_len, __u32 l4_len,
                    const statkey *key) {
  if (l4_len < l4_hdr_len + L7_SHORT_PEEK_LEN) {
    return;
  }

  flowkey fk;
  if (!l7_flowkey(key, &fk)) {
    return;
  }

  bool full = l4_len >= l4_hdr_len + L7_PEEK_LEN;
  void *payload = transport + l4_hdr_len;
  __u8 buf[L7_PEEK_LEN] = {};

  // Two constant-size calls rather than one with a variable length: the
  // memcpy / skb_load_bytes size must be a verifier-known constant.
  if (full ? !peek_payload(pc, payload, data_end, buf, L7_PEEK_LEN)
           : !peek_payload(pc, payload, data_end, buf, L7_SHORT_PEEK_LEN)) {
    return;
  }

  l7_store(&fk, buf, full ? L7_PEEK_LEN : L7_SHORT_PEEK_LEN, l4_proto);
}

// detect_and_cache_l7_skb is the skb-form counterpart for KProbes. Reads the
// L7 peek via bpf_probe_read_kernel (sk_buff payload is kernel memory).
// `payload_off` is the byte offset from skb->head to the L7 payload start
// (caller computes from transport_header + L4 hdr len).
//
// noinline: an inlined version of the body trips the same "R3 !read_ok"
// verifier issue on kernel 6.12 that process_l4_skb works around. Keep
// noinline unless re-tested across all supported kernels.
//
// Direction: the flowkey derived from `key` is direction-sensitive. All UDP
// callers build `key` via process_udp_recv, which normalises orientation to
// {src=remote, dst=local} regardless of send/receive direction. New callers
// must preserve this convention; inconsistent orientation would produce
// duplicate opposite-direction entries in flow_app_proto under BPF_NOEXIST.
static __attribute__((noinline)) void
detect_and_cache_l7_skb(struct sk_buff *skb, __u32 payload_off,
                        const statkey *key) {
  flowkey fk;
  if (!l7_flowkey(key, &fk)) {
    return;
  }

  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  // Only linear data is readable here; past tail lies allocator garbage.
  // Fragment payload (local TCP sends) is sniffed in tcp_sendmsg instead.
  __u32 tail = (__u32)BPF_CORE_READ(skb, tail);
  __u32 peek = L7_PEEK_LEN;
  if (payload_off + L7_PEEK_LEN > tail) {
    if (payload_off + L7_SHORT_PEEK_LEN > tail) {
      return;
    }
    peek = L7_SHORT_PEEK_LEN;
  }

  __u8 buf[L7_PEEK_LEN] = {};
  if (bpf_probe_read_kernel(buf, peek, head + payload_off) != 0) {
    return;
  }

  l7_store(&fk, buf, peek, key->proto);
}

// extract_tcp_flowkey_skb fills `key` (srcip, dstip, src_port, dst_port,
// proto) from an skb that carries an IPv4 or IPv6 + TCP header chain.
// Returns the byte offset from skb->head at which the TCP payload begins,
// or 0 if the skb isn't TCP or isn't well-formed for our purposes.
// Non-TCP protocols return 0 immediately, avoiding unnecessary header reads
// that would be discarded by the caller (sniff_tcp_skb).
//
// Non-first fragments return 0 too: ip_rcv/ipv6_rcv run ahead of reassembly,
// so the bytes at th_off are payload. Inert on the outbound side, which is
// pre-fragmentation.
static __attribute__((noinline)) __u32
extract_tcp_flowkey_skb(struct sk_buff *skb, statkey *key, __u16 eth_proto) {
  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  __u16 nh_off = BPF_CORE_READ(skb, network_header);
  // transport_header valid here: IP stack sets it before ip_local_out / ip_rcv.
  __u16 th_off = BPF_CORE_READ(skb, transport_header);

  __u8 ip_proto;

  switch (eth_proto) {
  case ETH_P_IP: {
    struct iphdr *iphdr = (struct iphdr *)(head + nh_off);
    ip_proto = BPF_CORE_READ(iphdr, protocol);
    if (ip_proto != IPPROTO_TCP) {
      return 0;
    }
    if (unlikely(bpf_ntohs(BPF_CORE_READ(iphdr, frag_off)) &
                 IP4_FRAG_OFFSET_MASK)) {
      return 0;
    }
    __be32 sa = BPF_CORE_READ(iphdr, saddr);
    __be32 da = BPF_CORE_READ(iphdr, daddr);
    MAP_V4_IN_V6(key->srcip, sa);
    MAP_V4_IN_V6(key->dstip, da);
    break;
  }
  case ETH_P_IPV6: {
    struct ipv6hdr *iphdr = (struct ipv6hdr *)(head + nh_off);
    ip_proto = BPF_CORE_READ(iphdr, nexthdr);
    // Walk up to 2 extension headers so TCP behind them is still detected.
    __u16 ext_skip = 0;
#pragma unroll 2
    for (int i = 0; i < 2; i++) {
      if (likely(ip_proto != IPPROTO_HOPOPTS && ip_proto != IPPROTO_ROUTING &&
                 ip_proto != IPPROTO_FRAGMENT && ip_proto != IPPROTO_DSTOPTS)) {
        break;
      }
      // 4 not 2: bytes 2-3 hold the frag offset. Safe — every header walked
      // here is >= 8 bytes.
      __u8 ext[4];
      if (bpf_probe_read_kernel(ext, sizeof(ext),
                                head + nh_off + sizeof(*iphdr) + ext_skip) !=
          0) {
        return 0;
      }
      if (ip_proto == IPPROTO_FRAGMENT) {
        if (unlikely((((__u16)ext[2] << 8) | (__u16)ext[3]) &
                     IP6_FRAG_OFFSET_MASK)) {
          return 0;
        }
        ip_proto = ext[0];
        ext_skip += 8;
      } else {
        ip_proto = ext[0];
        ext_skip += ((__u32)(ext[1] + 1) * 8);
      }
    }
    if (ip_proto != IPPROTO_TCP) {
      return 0;
    }
    BPF_CORE_READ_INTO(&key->srcip, iphdr, saddr);
    BPF_CORE_READ_INTO(&key->dstip, iphdr, daddr);
    break;
  }
  default:
    return 0;
  }

  struct tcphdr *tcp = (struct tcphdr *)(head + th_off);
  key->src_port = bpf_ntohs(BPF_CORE_READ(tcp, source));
  key->dst_port = bpf_ntohs(BPF_CORE_READ(tcp, dest));
  __u8 doff = BPF_CORE_READ_BITFIELD_PROBED(tcp, doff);
  if (unlikely(doff < 5)) {
    return 0;
  }

  key->proto = ip_proto;
  return (__u32)th_off + (__u32)doff * 4;
}

// sniff_tcp_skb performs the L7 detect-and-cache cycle for TCP packets
// observed at one of the IP-layer kprobes (ip_local_out/ip_rcv/
// ip6_local_out/ipv6_rcv). UDP L7 detection is handled exclusively by the
// dedicated ip_send_skb/skb_consume_udp hooks where the flowkey is
// consistent with pkt_count. Safe to call unconditionally; returns
// immediately for non-TCP or non-IP skbs.
static inline __attribute__((always_inline)) void
sniff_tcp_skb(struct sk_buff *skb, __u16 eth_proto) {
  // Gated here rather than only in detect_and_cache_l7_skb so that
  // extract_tcp_flowkey_skb — a noinline sub-program doing a dozen
  // BPF_CORE_READs — is skipped as well under --aggregate.
  if (aggregate_only) {
    return;
  }

  statkey key;
  __builtin_memset(&key, 0, sizeof(key));

  __u32 payload_off = extract_tcp_flowkey_skb(skb, &key, eth_proto);
  if (payload_off == 0) {
    return;
  }
  key.netns = skb_netns(skb); // for a --netns filter in l7_flowkey

  detect_and_cache_l7_skb(skb, payload_off, &key);
}

// ARP IPv4-over-Ethernet only. SPA→srcip, TPA→dstip, src_port=opcode.
// Inverse ARP (op 8/9), RARP (EtherType 0x8035), and InfiniBand ARP
// (htype=32) are intentionally excluded — out of scope.
// SPA/TPA loads use __builtin_memcpy: unaligned offsets inside the payload.
static inline __attribute__((always_inline)) bool
parse_arp(void *l3, void *data_end, statkey *key) {
  struct arphdr *arp = l3;
  if (unlikely((void *)arp + sizeof(*arp) > data_end)) {
    return false;
  }

  if (bpf_ntohs(arp->ar_hrd) != 1)
    return false;
  if (bpf_ntohs(arp->ar_pro) != ETH_P_IP)
    return false;
  if (arp->ar_hln != 6 || arp->ar_pln != 4)
    return false;

  // Payload: sha[6] spa[4] tha[6] tpa[4] = 20 bytes.
  void *payload = (void *)arp + sizeof(*arp);
  if (unlikely(payload + 20 > data_end)) {
    return false;
  }

  __be32 spa, tpa;
  __builtin_memcpy(&spa, payload + 6, 4);
  __builtin_memcpy(&tpa, payload + 16, 4);

  __builtin_memset(key, 0, sizeof(*key));
  MAP_V4_IN_V6(key->srcip, spa);
  MAP_V4_IN_V6(key->dstip, tpa);

  key->proto = PROTO_ARP_FAKE;
  key->src_port = bpf_ntohs(arp->ar_op);
  key->dst_port = 0;
  return true;
}

static inline __attribute__((always_inline)) int
process_ip4(pkt_ctx *pc, struct iphdr *ip4, void *data_end,
            statkey *key) {
  if (unlikely((void *)ip4 + sizeof(*ip4) > data_end)) {
    return NOK;
  }

  // ihl: header length in 32-bit words; <5 is malformed.
  __u8 ihl = ip4->ihl;
  if (unlikely(ihl < 5)) {
    return NOK;
  }
  __u32 ip4_hdr_len = (__u32)ihl * 4;

  if (unlikely((void *)ip4 + ip4_hdr_len > data_end)) {
    return NOK;
  }

  void *transport = (void *)ip4 + ip4_hdr_len;
  // Declared L4 length; 0 when tot_len is unset (BIG TCP), which skips L7.
  __u32 tot_len = bpf_ntohs(ip4->tot_len);
  __u32 l4_len = tot_len > ip4_hdr_len ? tot_len - ip4_hdr_len : 0;

  MAP_V4_IN_V6(key->srcip, ip4->saddr);
  MAP_V4_IN_V6(key->dstip, ip4->daddr);

  key->proto = ip4->protocol;

  // Non-first fragment: no L4 header to decode. OK rather than NOK so the
  // bytes still count, under a {src, dst, proto, 0, 0} row of their own.
  if (unlikely((bpf_ntohs(ip4->frag_off) & IP4_FRAG_OFFSET_MASK) != 0)) {
    return OK;
  }

  switch (ip4->protocol) {
  case IPPROTO_TCP: {
    struct tcphdr *tcp = transport;
    if (unlikely((void *)tcp + sizeof(*tcp) > data_end)) {
      return NOK;
    }
    key->src_port = bpf_ntohs(tcp->source);
    key->dst_port = bpf_ntohs(tcp->dest);
    pc->tcp_flags = ((__u8 *)tcp)[13]; // CWR ECE URG ACK PSH RST SYN FIN

    // doff is the TCP data offset in 32-bit words; <5 is malformed.
    __u8 doff = tcp->doff;
    if (likely(doff >= 5)) {
      detect_and_cache_l7(pc, transport, data_end, IPPROTO_TCP,
                          (__u32)doff * 4, l4_len, key);
    }
    break;
  }
  case IPPROTO_UDP: {
    struct udphdr *udp = transport;
    if (unlikely((void *)udp + sizeof(*udp) > data_end)) {
      return NOK;
    }
    key->src_port = bpf_ntohs(udp->source);
    key->dst_port = bpf_ntohs(udp->dest);
    detect_and_cache_l7(pc, transport, data_end, IPPROTO_UDP,
                        (__u32)sizeof(*udp), l4_len, key);
    dns_peek(pc, transport, data_end, l4_len, key);
    break;
  }
  case IPPROTO_ICMP: {
    struct icmphdr *icmp = transport;
    if (unlikely((void *)icmp + sizeof(*icmp) > data_end)) {
      return NOK;
    }
    // ICMP has no ports; stash type/code in the port slots.
    key->src_port = icmp->type;
    key->dst_port = icmp->code;
    break;
  }
    CASE_PARSE(IPPROTO_ESP, parse_esp)
    CASE_PARSE(IPPROTO_AH, parse_ah)
    CASE_PARSE(IPPROTO_GRE, parse_gre)
    CASE_PARSE(IPPROTO_OSPF, parse_ospf)
  }

  return OK;
}

static inline __attribute__((always_inline)) int
process_ip6(pkt_ctx *pc, struct ipv6hdr *ip6, void *data_end,
            statkey *key) {
  if (unlikely((void *)ip6 + sizeof(*ip6) > data_end)) {
    return NOK;
  }

  key->srcip = ip6->saddr;
  key->dstip = ip6->daddr;

  // Ext-header sizes: HopByHop/Routing/DstOpts = (hdr_ext_len+1)*8, Fragment
  // = 8.
  __u8 nexthdr = ip6->nexthdr;
  void *transport = (void *)ip6 + sizeof(*ip6);
  __u32 ext_len = 0; // extension-header bytes walked, for l4_len
  bool non_first_frag = false;

  // Cap at 2: deeper chains attribute to the last ext header (intentional).
#pragma unroll 2
  for (int i = 0; i < 2; i++) {
    if (likely(nexthdr != IPPROTO_HOPOPTS && nexthdr != IPPROTO_ROUTING &&
               nexthdr != IPPROTO_FRAGMENT && nexthdr != IPPROTO_DSTOPTS)) {
      break;
    }
    if (nexthdr == IPPROTO_FRAGMENT) {
      if (unlikely(transport + 8 > data_end))
        return NOK;
      // Frag header: next(8) res(8) offset:13|res:2|M:1 ident(32).
      __u16 frag_off = ((__u16)((__u8 *)transport)[2] << 8) |
                       (__u16)((__u8 *)transport)[3];
      if (frag_off & IP6_FRAG_OFFSET_MASK) {
        non_first_frag = true;
      }
      nexthdr = ((__u8 *)transport)[0];
      transport += 8;
      ext_len += 8;
    } else {
      if (unlikely(transport + 2 > data_end))
        return NOK;
      nexthdr = ((__u8 *)transport)[0];
      __u8 hdrlen = ((__u8 *)transport)[1];
      transport += ((__u32)(hdrlen + 1) * 8);
      ext_len += ((__u32)(hdrlen + 1) * 8);
    }
  }

  // Declared L4 length; 0 for a jumbogram (payload_len 0), which skips L7.
  __u32 payload_len = bpf_ntohs(ip6->payload_len);
  __u32 l4_len = payload_len > ext_len ? payload_len - ext_len : 0;

  // Valid for every fragment: the frag header carries the upper-layer proto.
  key->proto = nexthdr;

  if (unlikely(non_first_frag)) {
    return OK;
  }

  switch (nexthdr) {
  case IPPROTO_TCP: {
    struct tcphdr *tcp = transport;
    if (unlikely((void *)tcp + sizeof(*tcp) > data_end)) {
      return NOK;
    }
    key->src_port = bpf_ntohs(tcp->source);
    key->dst_port = bpf_ntohs(tcp->dest);
    pc->tcp_flags = ((__u8 *)tcp)[13]; // CWR ECE URG ACK PSH RST SYN FIN

    __u8 doff = tcp->doff;
    if (likely(doff >= 5)) {
      detect_and_cache_l7(pc, transport, data_end, IPPROTO_TCP,
                          (__u32)doff * 4, l4_len, key);
    }
    break;
  }
  case IPPROTO_UDP: {
    struct udphdr *udp = transport;
    if (unlikely((void *)udp + sizeof(*udp) > data_end)) {
      return NOK;
    }
    key->src_port = bpf_ntohs(udp->source);
    key->dst_port = bpf_ntohs(udp->dest);
    detect_and_cache_l7(pc, transport, data_end, IPPROTO_UDP,
                        (__u32)sizeof(*udp), l4_len, key);
    dns_peek(pc, transport, data_end, l4_len, key);
    break;
  }
  case IPPROTO_ICMPV6: {
    struct icmp6hdr *icmp = transport;
    if (unlikely((void *)icmp + sizeof(*icmp) > data_end)) {
      return NOK;
    }
    // ICMP has no ports; stash type/code in the port slots.
    key->src_port = icmp->icmp6_type;
    key->dst_port = icmp->icmp6_code;
    break;
  }
    CASE_PARSE(IPPROTO_ESP, parse_esp)
    CASE_PARSE(IPPROTO_AH, parse_ah)
    CASE_PARSE(IPPROTO_GRE, parse_gre)
    CASE_PARSE(IPPROTO_OSPF, parse_ospf)
  }

  return OK;
}

// update_val_flags counts one packet of size bytes for key, ORing tcp_flags
// into the row (0 where no TCP header was parsed).
static inline __attribute__((always_inline)) void
update_val_flags(statkey *key, size_t size, __u8 tcp_flags) {
  // Folded at load time when no --host/--port/--proto filter is set.
  if (filter_enabled && !filter_match(key)) {
    return;
  }

  // Grand total first: unconditional and eviction-proof. A PERCPU_ARRAY
  // lookup is a bounds check plus pointer arithmetic — no hashing — so the
  // cost in normal mode is noise, and keeping it always-on means the totals
  // are available without a second capture run.
  __u32 zero = 0;
  statvalue *tot = (statvalue *)bpf_map_lookup_elem(&total_count, &zero);
  // Cannot miss on a 1-entry array, but the verifier still demands the check.
  if (likely(tot)) {
    tot->packets += 1;
    tot->bytes += size;
  }

  // Folded at load time: --aggregate skips the per-flow LRU hash entirely.
  if (aggregate_only) {
    return;
  }

  // LRU_PERCPU_HASH: `val` is this CPU's slot. Plain stores are race-free.
  statvalue *val = (statvalue *)bpf_map_lookup_elem(&pkt_count, key);
  if (likely(val)) {
    val->packets += 1;
    val->bytes += size;
    val->tcp_flags |= tcp_flags;
    return;
  }

  // Lost BPF_NOEXIST race: += on this CPU's zeroed slot still sums correctly.
  statvalue initval = {.packets = 1, .bytes = size, .tcp_flags = tcp_flags};
  if (unlikely(bpf_map_update_elem(&pkt_count, key, &initval, BPF_NOEXIST) !=
               0)) {
    val = (statvalue *)bpf_map_lookup_elem(&pkt_count, key);
    if (val) {
      val->packets += 1;
      val->bytes += size;
      val->tcp_flags |= tcp_flags;
    }
  }
}

static inline __attribute__((always_inline)) void update_val(statkey *key,
                                                             size_t size) {
  update_val_flags(key, size, 0);
}

static inline __attribute__((always_inline)) bool
process_l3(pkt_ctx *pc, void *l3, void *data_end, __u16 proto_host,
           statkey *key) {
  // Skip the memset for non-IP traffic.
  if (proto_host != ETH_P_IP && proto_host != ETH_P_IPV6) {
    return false;
  }

  __builtin_memset(key, 0, sizeof(*key));
  key->netns = pc->netns;

  if (proto_host == ETH_P_IP) {
    return process_ip4(pc, (struct iphdr *)l3, data_end, key) == OK;
  }
  return process_ip6(pc, (struct ipv6hdr *)l3, data_end, key) == OK;
}

// l2_key keys a non-IP frame (LLDP, STP, PROFINET, MPLS, PPPoE, LACP, …) as
// a PROTO_L2_FAKE row, so it is counted rather than silently skipped.
static inline __attribute__((always_inline)) void
l2_key(const struct ethhdr *eth, void *l3, void *data_end, __u16 h_proto,
       statkey *key) {
  __builtin_memset(key, 0, sizeof(*key));
  __builtin_memcpy(&key->srcip, eth->h_source, sizeof(eth->h_source));
  __builtin_memcpy(&key->dstip, eth->h_dest, sizeof(eth->h_dest));
  key->proto = PROTO_L2_FAKE;
  if (h_proto >= ETH_P_802_3_MIN) {
    key->src_port = h_proto;
    return;
  }
  key->src_port = ETH_P_802_2;
  if (l3 + 1 <= data_end) {
    key->dst_port = *(__u8 *)l3; // LLC DSAP
  }
}

static inline __attribute__((always_inline)) void
process_eth(pkt_ctx *pc, void *data_end, __u64 pkt_len, __u8 dir) {
  void *data = pc->data;
  struct ethhdr *eth = data;

  if (unlikely((void *)eth + sizeof(*eth) > data_end)) {
    return;
  }

  __u16 h_proto = bpf_ntohs(eth->h_proto);
  void *l3 = (void *)eth + sizeof(*eth);

  // Unwrap up to two VLAN tags (802.1Q / QinQ): tci:16, proto:16.
#pragma unroll 2
  for (int i = 0; i < 2; i++) {
    if (h_proto != ETH_P_8021Q && h_proto != ETH_P_8021AD) {
      break;
    }
    if (unlikely(l3 + 4 > data_end)) {
      return;
    }
    h_proto = bpf_ntohs(*(__be16 *)(l3 + 2));
    l3 += 4;
  }

  statkey key;

  // Non-IP: ARP gets its own row (parse_arp zeroes the key itself), the
  // rest, and malformed ARP, an L2 row. --no-arp skips ARP altogether.
  if (h_proto != ETH_P_IP && h_proto != ETH_P_IPV6) {
    if (h_proto == ETH_P_ARP && !arp_enabled) {
      return;
    }
    if (h_proto != ETH_P_ARP || !parse_arp(l3, data_end, &key)) {
      l2_key(eth, l3, data_end, h_proto, &key);
    }
    key.dir = dir;
    update_val(&key, pkt_len);
    return;
  }

  if (!process_l3(pc, l3, data_end, h_proto, &key)) {
    return;
  }

  key.dir = dir;
  update_val_flags(&key, pkt_len, pc->tcp_flags);

  // NULL under XDP (no socket there): the branch folds away.
  if (pc->skb) {
    skb_record_srtt(pc->skb, &key);
  }
}

static inline __attribute__((always_inline)) void
tc_process_packet(struct __sk_buff *skb, __u8 dir) {
  if (!mark_ok(skb->mark)) {
    return;
  }

  pkt_ctx pc = {.skb = skb, .data = (void *)(long)skb->data};
  void *data_end = (void *)(long)skb->data_end;

  process_eth(&pc, data_end, skb->len, dir);
}

static inline __attribute__((always_inline)) void
xdp_process_packet(struct xdp_md *xdp) {
  pkt_ctx pc = {.skb = NULL, .data = (void *)(long)xdp->data};
  void *data_end = (void *)(long)xdp->data_end;

  process_eth(&pc, data_end, bpf_xdp_get_buff_len(xdp), DIR_IN);
}

static inline __attribute__((always_inline)) bool
process_tcp(bool receive, struct sock *sk, statkey *key, pid_t pid) {
  __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

  // Receive flips local→dst / remote→src.
  struct in6_addr *src = receive ? &key->dstip : &key->srcip;
  struct in6_addr *dst = receive ? &key->srcip : &key->dstip;

  switch (family) {
  case AF_INET: {
    __be32 ip4_local = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    __be32 ip4_remote = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    MAP_V4_IN_V6(*src, ip4_local);
    MAP_V4_IN_V6(*dst, ip4_remote);
    break;
  }
  case AF_INET6:
    BPF_CORE_READ_INTO(src, sk, __sk_common.skc_v6_rcv_saddr);
    BPF_CORE_READ_INTO(dst, sk, __sk_common.skc_v6_daddr);
    break;
  default:
    return false;
  }

  __u16 local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
  if (unlikely(local_port == 0)) {
    // Unbound socket: source port lives in inet_sport (network order).
    struct inet_sock *isk = (struct inet_sock *)sk;
    local_port = bpf_ntohs(BPF_CORE_READ(isk, inet_sport));
  }
  __u16 remote_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

  if (receive) {
    key->src_port = remote_port;
    key->dst_port = local_port;
  } else {
    key->src_port = local_port;
    key->dst_port = remote_port;
  }

  key->proto = IPPROTO_TCP;
  key->pid = pid;

  return true;
}

// On success, publishes the parsed udphdr via udphdr_out (NULL to skip).
//
// eth_proto is the address family (ETH_P_IP / ETH_P_IPV6). Send hooks pass
// their own: at ip_send_skb entry skb->protocol is still 0 (ip_output sets it
// later), which used to drop every IPv4 UDP send. Receive passes
// skb->protocol, which eth_type_trans has set by then.
static inline __attribute__((always_inline)) bool
process_udp_recv(bool receive, struct sk_buff *skb, statkey *key, pid_t pid,
                 __u16 eth_proto, struct udphdr **udphdr_out) {
  // Cache the CO-RE chain; compiler can't CSE across relocations.
  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  __u16 nh_off = BPF_CORE_READ(skb, network_header);
  __u16 th_off = BPF_CORE_READ(skb, transport_header);

  struct udphdr *udphdr = (struct udphdr *)(head + th_off);

  // Header has src=peer/dst=us; flip when sending.
  struct in6_addr *ip_src = receive ? &key->srcip : &key->dstip;
  struct in6_addr *ip_dst = receive ? &key->dstip : &key->srcip;

  switch (eth_proto) {
  case ETH_P_IP: {
    struct iphdr *iphdr = (struct iphdr *)(head + nh_off);
    __be32 ip4_pkt_src = BPF_CORE_READ(iphdr, saddr);
    __be32 ip4_pkt_dst = BPF_CORE_READ(iphdr, daddr);
    MAP_V4_IN_V6(*ip_src, ip4_pkt_src);
    MAP_V4_IN_V6(*ip_dst, ip4_pkt_dst);
    break;
  }
  case ETH_P_IPV6: {
    struct ipv6hdr *iphdr = (struct ipv6hdr *)(head + nh_off);
    BPF_CORE_READ_INTO(ip_src, iphdr, saddr);
    BPF_CORE_READ_INTO(ip_dst, iphdr, daddr);
    break;
  }
  default:
    return false;
  }

  __u16 pkt_src_port = bpf_ntohs(BPF_CORE_READ(udphdr, source));
  __u16 pkt_dst_port = bpf_ntohs(BPF_CORE_READ(udphdr, dest));

  if (receive) {
    key->src_port = pkt_src_port;
    key->dst_port = pkt_dst_port;
  } else {
    key->src_port = pkt_dst_port;
    key->dst_port = pkt_src_port;
  }

  key->proto = IPPROTO_UDP;
  key->pid = pid;

  // Publish only on success; failure leaves caller's pointer untouched.
  if (udphdr_out)
    *udphdr_out = udphdr;

  return true;
}

// Returns the IP-payload length (0 if header math fails sanity).
static inline __attribute__((always_inline)) size_t
process_icmp4(struct sk_buff *skb, statkey *key, pid_t pid) {
  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  __u16 nh_off = BPF_CORE_READ(skb, network_header);
  __u16 th_off = BPF_CORE_READ(skb, transport_header);

  struct icmphdr *icmphdr = (struct icmphdr *)(head + th_off);
  struct iphdr *iphdr = (struct iphdr *)(head + nh_off);

  __be32 ip4_src = BPF_CORE_READ(iphdr, saddr);
  __be32 ip4_dst = BPF_CORE_READ(iphdr, daddr);
  MAP_V4_IN_V6(key->srcip, ip4_src);
  MAP_V4_IN_V6(key->dstip, ip4_dst);

  // ICMP has no ports; stash type/code in the port slots.
  key->src_port = BPF_CORE_READ(icmphdr, type);
  key->dst_port = BPF_CORE_READ(icmphdr, code);

  key->proto = IPPROTO_ICMP;
  key->pid = pid;

  __u16 tot_len = bpf_ntohs(BPF_CORE_READ(iphdr, tot_len));
  __u16 ihl_bytes = (__u16)(BPF_CORE_READ_BITFIELD_PROBED(iphdr, ihl) * 4);
  size_t msglen = (ihl_bytes <= tot_len) ? (tot_len - ihl_bytes) : 0;

  return msglen;
}

// Returns the ICMPv6 payload length (IPv6 payload_len field).
static inline __attribute__((always_inline)) size_t
process_icmp6(struct sk_buff *skb, statkey *key, pid_t pid) {
  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  __u16 nh_off = BPF_CORE_READ(skb, network_header);
  __u16 th_off = BPF_CORE_READ(skb, transport_header);

  struct icmp6hdr *icmphdr = (struct icmp6hdr *)(head + th_off);
  struct ipv6hdr *iphdr = (struct ipv6hdr *)(head + nh_off);

  BPF_CORE_READ_INTO(&key->srcip, iphdr, saddr);
  BPF_CORE_READ_INTO(&key->dstip, iphdr, daddr);

  // ICMP has no ports; stash type/code in the port slots.
  key->src_port = BPF_CORE_READ(icmphdr, icmp6_type);
  key->dst_port = BPF_CORE_READ(icmphdr, icmp6_code);

  key->proto = IPPROTO_ICMPV6;
  key->pid = pid;

  return bpf_ntohs(BPF_CORE_READ(iphdr, payload_len));
}

// decode_l4_meta fills the port slots from the first bytes of an ESP/AH/GRE/
// OSPF header, read from kernel memory into `b`. Same encoding as parse_esp /
// parse_ah / parse_gre / parse_ospf use on the direct-packet-access path, so
// both paths produce identical keys — keep them in step.
static inline __attribute__((always_inline)) void
decode_l4_meta(const __u8 *b, __u8 ip_proto, statkey *key) {
  switch (ip_proto) {
  case IPPROTO_ESP: // SPI at 0, split high/low 16 bits
    key->src_port = ((__u16)b[0] << 8) | b[1];
    key->dst_port = ((__u16)b[2] << 8) | b[3];
    break;
  case IPPROTO_AH: // SPI at 4
    key->src_port = ((__u16)b[4] << 8) | b[5];
    key->dst_port = ((__u16)b[6] << 8) | b[7];
    break;
  case IPPROTO_GRE: // src_port=inner proto, dst_port=flags
    key->src_port = ((__u16)b[2] << 8) | b[3];
    key->dst_port = ((__u16)b[0] << 8) | b[1];
    break;
  case IPPROTO_OSPF: // src_port=type, dst_port=version
    key->src_port = b[1];
    key->dst_port = b[0];
    break;
  case IPPROTO_ICMP:   // src_port=type, dst_port=code, as in process_ip4
  case IPPROTO_ICMPV6: // and process_ip6
    key->src_port = b[0];
    key->dst_port = b[1];
    break;
  }
}

// Fill `key` from an skb for ESP/AH/GRE/OSPF or, with `icmp_only`, for
// ICMP/ICMPv6 alone; returns 0 to skip everything else. TCP/UDP have their
// own kprobes. ICMP is counted only on send, at ip{,6}_output (see the
// kprobe there); received ICMP is counted in icmp_rcv/icmpv6_rcv after
// local delivery, where forwarded traffic is not.
//
// Leaves pid/comm/cgroup unset; the caller decides attribution.
//
// Non-first fragments count under zeroed port slots, as in process_ip4 /
// process_ip6: their bytes at the L4 offset are payload, not a header.
//
// eth_proto (ETH_P_IP / ETH_P_IPV6) comes from the hook, not skb->protocol:
// at ip{,6}_local_out entry that field is not set yet either — it is 0 for a
// fresh socket skb, and a tunnel's *inner* protocol for an encapsulated one,
// which would parse an ip6gre outer header as IPv4. The hook's family is
// always right.
//
// Length: on the send side (ip{,6}_local_out entry) the IP length field is
// still 0 — __ip_local_out / __ip6_local_out fill it in after our probe — so
// fall back to skb->len, which there spans exactly the IP packet (data sits
// at the network header). On receive the header field is authoritative:
// skb->len may still include link-layer padding that ip_rcv trims later.
//
// __noinline: inlining tripped "R3 !read_ok" in the verifier on kernel 6.12.
static __attribute__((noinline)) size_t process_l4_skb(struct sk_buff *skb,
                                                       statkey *key,
                                                       __u16 eth_proto,
                                                       bool icmp_only) {
  unsigned char *head = (unsigned char *)BPF_CORE_READ(skb, head);
  __u16 nh_off = BPF_CORE_READ(skb, network_header);
  __u32 skb_len = BPF_CORE_READ(skb, len);
  // End of linear data, as an offset from head. Reads past it would return
  // whatever follows in the allocation, not packet bytes.
  __u32 tail = (__u32)BPF_CORE_READ(skb, tail);

  __u8 ip_proto;
  size_t ip_payload_len;
  __u32 l4_off;
  bool non_first_frag = false;

  switch (eth_proto) {
  case ETH_P_IP: {
    struct iphdr *iphdr = (struct iphdr *)(head + nh_off);
    ip_proto = BPF_CORE_READ(iphdr, protocol);

    if (icmp_only ? ip_proto != IPPROTO_ICMP
                  : (ip_proto != IPPROTO_ESP && ip_proto != IPPROTO_AH &&
                     ip_proto != IPPROTO_GRE && ip_proto != IPPROTO_OSPF)) {
      return 0;
    }

    non_first_frag = (bpf_ntohs(BPF_CORE_READ(iphdr, frag_off)) &
                      IP4_FRAG_OFFSET_MASK) != 0;

    __be32 ip4_src = BPF_CORE_READ(iphdr, saddr);
    __be32 ip4_dst = BPF_CORE_READ(iphdr, daddr);
    MAP_V4_IN_V6(key->srcip, ip4_src);
    MAP_V4_IN_V6(key->dstip, ip4_dst);

    __u32 tot_len = bpf_ntohs(BPF_CORE_READ(iphdr, tot_len));
    if (tot_len == 0) {
      tot_len = skb_len; // send side: not filled in yet (see above)
    }
    __u8 ihl_raw = (__u8)BPF_CORE_READ_BITFIELD_PROBED(iphdr, ihl);
    // ihl < 5 is malformed; match process_ip4.
    if (unlikely(ihl_raw < 5)) {
      return 0;
    }
    __u32 ihl_bytes = (__u32)ihl_raw * 4;
    ip_payload_len = (ihl_bytes <= tot_len) ? (size_t)(tot_len - ihl_bytes) : 0;
    l4_off = (__u32)nh_off + ihl_bytes;
    break;
  }
  case ETH_P_IPV6: {
    struct ipv6hdr *iphdr = (struct ipv6hdr *)(head + nh_off);
    ip_proto = BPF_CORE_READ(iphdr, nexthdr);

    // Walk up to 2 ext headers so ESP/AH/GRE/OSPF behind them attribute.
    __u16 ext_skip = 0;
#pragma unroll 2
    for (int i = 0; i < 2; i++) {
      if (likely(ip_proto != IPPROTO_HOPOPTS && ip_proto != IPPROTO_ROUTING &&
                 ip_proto != IPPROTO_FRAGMENT && ip_proto != IPPROTO_DSTOPTS)) {
        break;
      }
      // 4 bytes: a fragment header's offset lives in bytes 2-3. Safe —
      // every header walked here is >= 8 bytes.
      __u8 ext[4];
      __u32 ext_off = (__u32)nh_off + (__u32)sizeof(*iphdr) + ext_skip;
      if (ext_off + sizeof(ext) > tail ||
          bpf_probe_read_kernel(ext, sizeof(ext), head + ext_off) != 0) {
        return 0;
      }
      if (ip_proto == IPPROTO_FRAGMENT) {
        if ((((__u16)ext[2] << 8) | (__u16)ext[3]) & IP6_FRAG_OFFSET_MASK) {
          non_first_frag = true;
        }
        ip_proto = ext[0];
        ext_skip += 8;
      } else {
        ip_proto = ext[0];
        ext_skip += ((__u32)(ext[1] + 1) * 8);
      }
    }

    if (icmp_only ? ip_proto != IPPROTO_ICMPV6
                  : (ip_proto != IPPROTO_ESP && ip_proto != IPPROTO_AH &&
                     ip_proto != IPPROTO_GRE && ip_proto != IPPROTO_OSPF)) {
      return 0;
    }

    BPF_CORE_READ_INTO(&key->srcip, iphdr, saddr);
    BPF_CORE_READ_INTO(&key->dstip, iphdr, daddr);

    __u32 payload_len = bpf_ntohs(BPF_CORE_READ(iphdr, payload_len));
    if (payload_len == 0 && skb_len > sizeof(*iphdr)) {
      payload_len = skb_len - (__u32)sizeof(*iphdr); // send side, see above
    }
    ip_payload_len =
        (ext_skip <= payload_len) ? (size_t)(payload_len - ext_skip) : 0;
    l4_off = (__u32)nh_off + (__u32)sizeof(*iphdr) + ext_skip;
    break;
  }
  default:
    return 0;
  }

  key->proto = ip_proto;

  // 8 bytes cover every field decode_l4_meta reads (AH SPI ends at byte 8).
  // Slots stay zero when the header is not in linear data or the read fails.
  if (!non_first_frag && l4_off + 8 <= tail) {
    __u8 l4[8];
    if (bpf_probe_read_kernel(l4, sizeof(l4), head + l4_off) == 0) {
      decode_l4_meta(l4, ip_proto, key);
    }
  }

  return ip_payload_len;
}

static inline __attribute__((always_inline)) size_t
process_udp_send(struct sk_buff *skb, statkey *key, pid_t pid,
                 __u16 eth_proto) {
  // Reuse the udphdr that process_udp_recv resolved.
  struct udphdr *udphdr = NULL;
  if (!process_udp_recv(false, skb, key, pid, eth_proto, &udphdr))
    return 0;

  return bpf_ntohs(BPF_CORE_READ(udphdr, len));
}

#ifdef PKTSTAT_NEEDS_CGROUP_HELPERS

// v1 task-walk. Wrong in softirq — prefer bpf_skb_cgroup_id() when skb exists.
static inline __attribute__((always_inline)) __u64
get_current_cgroup_id_v1(void) {
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  struct cgroup *cgroup = BPF_CORE_READ(task, cgroups, subsys[0], cgroup);

  return get_cgroup_id(cgroup);
}

// Umbrella helper; verifier folds the v1/v2 branch via cgrpfs_magic.
static inline __attribute__((always_inline)) __u64 get_current_cgroup_id(void) {
  if (bpf_core_enum_value_exists(enum bpf_func_id,
                                 BPF_FUNC_get_current_cgroup_id) &&
      cgrpfs_magic == CGROUP2_FSMAGIC) {
    return bpf_get_current_cgroup_id();
  }

  return get_current_cgroup_id_v1();
}

#endif // PKTSTAT_NEEDS_CGROUP_HELPERS
