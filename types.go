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
	SrcIP    netip.Addr `json:"srcIp"`
	DstIP    netip.Addr `json:"dstIp"`
	Proto    string     `json:"proto"`
	Comm     string     `json:"comm,omitempty"`
	CGroup   string     `json:"cgroup,omitempty"`
	AppProto string     `json:"appProto,omitempty"`
	Dir      string     `json:"dir,omitempty"`
	Reason   string     `json:"dropReason,omitempty"` // --drops only

	// Time stamps --interval reports (the end of the interval); zero and
	// omitted otherwise.
	Time time.Time `json:"time,omitzero"`

	// NetnsName is the /run/netns name of Netns, when it has one.
	NetnsName string  `json:"netnsName,omitempty"`
	Bytes     uint64  `json:"bytes"`
	Packets   uint64  `json:"packets"`
	Bitrate   float64 `json:"bitrate"`
	Pid       int32   `json:"pid,omitempty"`
	Netns     uint32  `json:"netns,omitempty"` // namespace inode; 0 in TC/XDP
	SrcPort   uint16  `json:"srcPort"`
	DstPort   uint16  `json:"dstPort"`

	// cgroupID is the raw id behind CGroup. Flow identity across snapshots
	// (flowDeltas) keys on it rather than on CGroup, whose text can change
	// from the "cgroup-id: N" placeholder to the real path once resolved.
	cgroupID uint64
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
