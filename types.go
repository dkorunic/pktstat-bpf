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

	// When the flow's pkt_count entry was created and last counted, to the
	// second (zero when unknown). FlowBitrate is Bytes over that active
	// span (at least 1 s), unlike Bitrate, which spreads them over the run.
	FirstSeen time.Time `json:"firstSeen,omitzero"`
	LastSeen  time.Time `json:"lastSeen,omitzero"`

	// The flow's other side of a NAT (--nat): post-translation addresses
	// for a pre-NAT row, pre-translation ones for a post-NAT row.
	NatSrcIP netip.Addr `json:"natSrcIp,omitzero"`
	NatDstIP netip.Addr `json:"natDstIp,omitzero"`

	// The inner flow a VXLAN or Geneve row carries, and its VNI (packet
	// modes; from the outer flow's first packet).
	InnerSrcIP netip.Addr `json:"innerSrcIp,omitzero"`
	InnerDstIP netip.Addr `json:"innerDstIp,omitzero"`
	Proto      string     `json:"proto"`
	Comm       string     `json:"comm,omitempty"`
	CGroup     string     `json:"cgroup,omitempty"`
	AppProto   string     `json:"appProto,omitempty"`
	Dir        string     `json:"dir,omitempty"`
	Reason     string     `json:"dropReason,omitempty"` // --drops only

	// MACs of an L2 (non-IP) row, whose SrcIP/DstIP stay unset. Empty in
	// --drops, which has no MAC header to read.
	SrcMAC string `json:"srcMac,omitempty"`
	DstMAC string `json:"dstMac,omitempty"`

	// Names from DNS answers seen on the wire (--resolve).
	SrcHost string `json:"srcHost,omitempty"`
	DstHost string `json:"dstHost,omitempty"`

	// Names of the --netnames ranges the addresses fall in.
	SrcNetName string `json:"srcNetName,omitempty"`
	DstNetName string `json:"dstNetName,omitempty"`

	// CommunityID is the flow's Community ID v1 (--community-id).
	CommunityID string `json:"communityId,omitempty"`

	// ConnFail is why the TCP connection failed or was reset (KProbes).
	ConnFail string `json:"connFail,omitempty"`

	// Role is what the source end is: "client" or "server" (TCP/UDP). From
	// the TCP handshake in KProbes mode, else by which port is ephemeral.
	Role string `json:"role,omitempty"`

	// Iface is the interface a TC/XDP row was counted on.
	Iface string `json:"iface,omitempty"`

	// NetnsName is the /run/netns name of Netns, when it has one.
	NetnsName string `json:"netnsName,omitempty"`

	// DNS over UDP, for flows to or from port 53: responses seen, those with
	// a non-zero rcode, the latest rcode, and the mean query→response time
	// over responses whose query was also seen (0 = none matched).
	DNSRcode string `json:"dnsRcode,omitempty"`
	// The flow's IP TTL / hop limit range, DSCP values (ORed) and ECN marks
	// (ECN-capable or congestion experienced: see ecnName), packet modes.
	ECN        string `json:"ecn,omitempty"`
	InnerProto string `json:"innerProto,omitempty"`

	// What a TLS flow negotiated, from its ServerHello (--tls).
	TLSVersion string `json:"tlsVersion,omitempty"`
	TLSCipher  string `json:"tlsCipher,omitempty"`
	ALPN       string `json:"alpn,omitempty"`

	Bytes        uint64  `json:"bytes"`
	Packets      uint64  `json:"packets"`
	Bitrate      float64 `json:"bitrate"`
	FlowBitrate  float64 `json:"flowBitrate,omitempty"`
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
	VNI    uint32 `json:"vni,omitempty"`

	// ConnectUs is how long the local connect() took, SYN to ESTABLISHED,
	// SYN retransmits included (KProbes, connections we opened; 0 = none).
	ConnectUs uint32 `json:"connectUs,omitempty"`
	// IdleSec is the seconds since LastSeen; JSON renders it only when
	// LastSeen is known (MarshalJSON).
	IdleSec uint32 `json:"-"`

	DNSResponses uint32 `json:"dnsResponses,omitempty"`
	DNSErrors    uint32 `json:"dnsErrors,omitempty"`

	InnerSrcPort uint16 `json:"innerSrcPort,omitempty"`
	InnerDstPort uint16 `json:"innerDstPort,omitempty"`

	NatSrcPort uint16 `json:"natSrcPort,omitempty"`
	NatDstPort uint16 `json:"natDstPort,omitempty"`

	SrcPort uint16 `json:"srcPort"`
	DstPort uint16 `json:"dstPort"`

	TTLMin uint8 `json:"ttlMin,omitempty"`
	TTLMax uint8 `json:"ttlMax,omitempty"`
	DSCP   uint8 `json:"dscp,omitempty"`

	// TCPFlags is the union of TCP flags seen (packet modes only); JSON
	// renders it by name in MarshalJSON.
	TCPFlags uint8 `json:"-"`
}

type kprobeHook struct {
	prog   *ebpf.Program
	kprobe string
	ret    bool // attach as a kretprobe (function return)
	// optional: the function exists only on some kernels; a missing symbol
	// skips this hook and every later one on it, silently.
	optional bool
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
