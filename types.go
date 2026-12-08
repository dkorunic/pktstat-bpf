// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
)

type statEntry struct {
	SrcIP netip.Addr `json:"srcIp"`
	DstIP netip.Addr `json:"dstIp"`

	// Time stamps --interval reports (the end of the interval); zero and
	// omitted otherwise.
	Time time.Time `json:"time,omitzero"`

	// The flow's other side of a NAT (--nat): post-translation addresses
	// for a pre-NAT row, pre-translation ones for a post-NAT row.
	NatSrcIP netip.Addr `json:"natSrcIp,omitzero"`
	NatDstIP netip.Addr `json:"natDstIp,omitzero"`
	Proto    string     `json:"proto"`
	Comm     string     `json:"comm,omitempty"`
	CGroup   string     `json:"cgroup,omitempty"`
	AppProto string     `json:"appProto,omitempty"`
	Dir      string     `json:"dir,omitempty"`
	Reason   string     `json:"dropReason,omitempty"` // --drops only

	// MACs of an L2 (non-IP) row, whose SrcIP/DstIP stay unset. Empty in
	// --drops, which has no MAC header to read.
	SrcMAC string `json:"srcMac,omitempty"`
	DstMAC string `json:"dstMac,omitempty"`

	// NetnsName is the /run/netns name of Netns, when it has one.
	NetnsName string `json:"netnsName,omitempty"`

	// DNS over UDP, for flows to or from port 53: responses seen, those with
	// a non-zero rcode, the latest rcode, and the mean query→response time
	// over responses whose query was also seen (0 = none matched).
	DNSRcode     string  `json:"dnsRcode,omitempty"`
	Bytes        uint64  `json:"bytes"`
	Packets      uint64  `json:"packets"`
	Bitrate      float64 `json:"bitrate"`
	DNSLatencyUs uint64  `json:"dnsLatencyUs,omitempty"`

	// cgroupID is the raw id behind CGroup. Flow identity across snapshots
	// (flowDeltas) keys on it rather than on CGroup, whose text can change
	// from the "cgroup-id: N" placeholder to the real path once resolved.
	cgroupID uint64
	Pid      int32  `json:"pid,omitempty"`
	Netns    uint32 `json:"netns,omitempty"` // namespace inode; 0 in TC/XDP
	// SRTTUs is the flow's smoothed TCP RTT in microseconds, as last seen
	// by the kernel (TCP in KProbes, TC and cgroup modes; 0 = no sample).
	SRTTUs uint32 `json:"srttUs,omitempty"`

	DNSResponses uint32 `json:"dnsResponses,omitempty"`
	DNSErrors    uint32 `json:"dnsErrors,omitempty"`

	NatSrcPort uint16 `json:"natSrcPort,omitempty"`
	NatDstPort uint16 `json:"natDstPort,omitempty"`

	SrcPort uint16 `json:"srcPort"`
	DstPort uint16 `json:"dstPort"`

	// TCPFlags is the union of TCP flags seen (packet modes only); JSON
	// renders it by name in MarshalJSON.
	TCPFlags uint8 `json:"-"`
}

type kprobeHook struct {
	prog   *ebpf.Program
	kprobe string
	ret    bool // attach as a kretprobe (function return)
}

// aggEntry is one aggregated row: either the grand total (Key == "") or one
// group under --aggregate-by.
//
// Flows counts the per-flow rows collapsed into this entry. It is a pointer
// because a totals-only run reads the BPF total_count counter without ever
// materialising per-flow rows, so the flow count is genuinely unknown there —
// and reporting 0 would be indistinguishable from "no traffic". Nil means
// unknown and is omitted from both output formats.
type aggEntry struct {
	Time    time.Time `json:"time,omitzero"` // see statEntry.Time
	Flows   *uint64   `json:"flows,omitempty"`
	Key     string    `json:"key,omitempty"`
	Bytes   uint64    `json:"bytes"`
	Packets uint64    `json:"packets"`
	Bitrate float64   `json:"bitrate"`
	Pps     float64   `json:"pps"`
}

const bitsPerByte = 8

// setRates derives Bitrate and Pps from the summed counters over dur seconds.
func (e *aggEntry) setRates(dur float64) {
	e.Bitrate = bitsPerByte * float64(e.Bytes) / dur
	e.Pps = float64(e.Packets) / dur
}
