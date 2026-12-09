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

#define PKTSTAT_NEEDS_CGROUP_HELPERS
#include "counter_common.h"

// cookie → PID/comm, populated on sock_create, deleted on sock_release.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, __u64);
  __type(value, sockinfo);
} sock_info SEC(".maps");

// Cleared at load (applyTaskHelper) when cgroup_skb or cgroup/sock_create
// programs cannot call bpf_get_current_task (before ~5.5); the verifier then
// folds both uses away. CO-RE cannot guard it: the helper exists on those
// kernels, just not for these program types.
volatile const __u8 task_helper_ok = 1;

// Cleared at load when cgroup/sock_create programs cannot call
// bpf_get_socket_cookie (5.4): sock_info cannot be keyed, so the sock
// programs do nothing and Go leaves them unattached.
volatile const __u8 sock_cookie_ok = 1;

static inline __attribute__((always_inline)) void
process_cgroup_skb(struct __sk_buff *skb, __u8 dir) {
  if (!mark_ok(skb->mark)) {
    return;
  }

  pkt_ctx pc = {.ctx = skb, .skb = skb, .data = (void *)(long)skb->data};
  void *data_end = (void *)(long)skb->data_end;
  __u64 pkt_len = skb->len;

  // Socket first: its netns must be in the key before process_l3 runs the
  // L7/DNS hooks, or a --netns filter would reject every flow there.
  sockinfo *ski = NULL;
  __u64 cookie = bpf_get_socket_cookie(skb);
  // Cookie 0 = no socket; skip to avoid stale-entry hits.
  if (likely(cookie != 0)) {
    ski = bpf_map_lookup_elem(&sock_info, &cookie);
    if (likely(ski)) {
      pc.netns = ski->netns;
    }
  }

  // cgroup_skb sees the packet at L3; bypass the eth parse.
  statkey key;
  if (!process_l3(&pc, pc.data, data_end, bpf_ntohs(skb->protocol), &key)) {
    return;
  }

  if (likely(ski)) {
    key.pid = ski->pid;
    __builtin_memcpy(key.comm, ski->comm, sizeof(key.comm));
  }

  // Branch folded at load time via cgrpfs_magic.
  // Without the task helper the v1 walk is out of reach; the socket's v2
  // cgroup (under /sys/fs/cgroup/unified on hybrid hosts) is the best left.
  if (cgrpfs_magic == CGROUP2_FSMAGIC || !task_helper_ok) {
    key.cgroupid = bpf_skb_cgroup_id(skb);
  } else if (likely(ski)) {
    // v1: the creating task's cgroup, recorded at sock_create. The current
    // task is wrong here: ingress runs in softirq, on whatever task the CPU
    // interrupted.
    key.cgroupid = ski->cgroupid;
  } else if (dir == DIR_OUT) {
    // ponytail: no sock_info (accepted or pre-existing socket); a send from
    // process context is the sender's, softirq ACKs/retransmits still misfile.
    key.cgroupid = get_current_cgroup_id_v1();
  }

  key.dir = dir;
  update_val_flags(&key, pkt_len, pc.tcp_flags, pc.ttl, pc.tos);
  skb_record_srtt(skb, &key);
}

SEC("cgroup/sock_create")
int cgroup_sock_create(struct bpf_sock *sk) {
  if (!sock_cookie_ok) {
    return ALLOW_SK;
  }

  __u64 cookie = bpf_get_socket_cookie(sk);
  // High 32 bits hold TGID (userspace PID).
  sockinfo ski = {
      .pid = bpf_get_current_pid_tgid() >> 32,
      .comm = {0},
  };

  bpf_get_current_comm(ski.comm, sizeof(ski.comm));
  // A userspace socket is created in its creator's namespace (this hook
  // does not run for kernel sockets, which may name another one).
  if (task_helper_ok) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    ski.netns = BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
    // Under v1 the packet hooks cannot ask the skb (bpf_skb_cgroup_id names
    // a v2 cgroup) and the current task there may be anyone's.
    if (cgrpfs_magic != CGROUP2_FSMAGIC) {
      ski.cgroupid = get_current_cgroup_id_v1();
    }
  }

  bpf_map_update_elem(&sock_info, &cookie, &ski, BPF_ANY);

  return ALLOW_SK;
}

// Counterpart to sock_create; frees the sock_info slot eagerly so the LRU
// map doesn't carry dead bindings until natural eviction.
SEC("cgroup/sock_release")
int cgroup_sock_release(struct bpf_sock *sk) {
  if (!sock_cookie_ok) {
    return ALLOW_SK;
  }

  __u64 cookie = bpf_get_socket_cookie(sk);
  if (likely(cookie != 0)) {
    bpf_map_delete_elem(&sock_info, &cookie);
  }

  return ALLOW_SK;
}

SEC("cgroup_skb/ingress")
int cgroup_skb_ingress(struct __sk_buff *skb) {
  process_cgroup_skb(skb, DIR_IN);

  return ALLOW_PKT;
}

SEC("cgroup_skb/egress")
int cgroup_skb_egress(struct __sk_buff *skb) {
  process_cgroup_skb(skb, DIR_OUT);

  return ALLOW_PKT;
}

char __license[] SEC("license") = "Dual MIT/GPL";
