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

#include "counter_common.h"

// Two programs rather than one attached twice: a TCX program cannot reliably
// tell which hook it runs on (ingress_ifindex is also set on forwarded
// egress packets), and the direction is part of the flow key.
SEC("tc")
int tc_ingress(struct __sk_buff *skb) {
  tc_process_packet(skb, DIR_IN);

  return TC_ACT_UNSPEC;
}

SEC("tc")
int tc_egress(struct __sk_buff *skb) {
  tc_process_packet(skb, DIR_OUT);

  return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "Dual MIT/GPL";
