// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"net/netip"
	"strings"
	"testing"
)

func synRow(src, dst string, dport uint16, flags uint8) statEntry {
	return statEntry{
		Proto: protoTCP, SrcIP: netip.MustParseAddr(src), DstIP: netip.MustParseAddr(dst),
		SrcPort: 40000, DstPort: dport, TCPFlags: flags, Packets: 1, Bytes: 60,
	}
}

func TestIsHalfOpen(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		proto string
		flags uint8
		want  bool
	}{
		{protoTCP, tcpFlagSYN, true},
		{protoTCP, tcpFlagSYN | 0x04, true}, // SYN answered by RST: still never connected
		{protoTCP, tcpFlagSYN | tcpFlagACK, false},
		{protoTCP, tcpFlagACK, false},
		{protoTCP, 0, false}, // KProbes rows carry no flags
		{protoUDP, tcpFlagSYN, false},
	} {
		e := statEntry{Proto: tc.proto, TCPFlags: tc.flags}
		if got := isHalfOpen(&e); got != tc.want {
			t.Errorf("isHalfOpen(%s, %#x) = %v, want %v", tc.proto, tc.flags, got, tc.want)
		}
	}
}

func TestHalfOpenSummary(t *testing.T) {
	t.Parallel()

	rows := make([]statEntry, 0, 131)

	// A port scan: one source, 25 ports on one host.
	for p := range uint16(25) {
		rows = append(rows, synRow("203.0.113.7", "10.0.0.9", 1000+p, tcpFlagSYN))
	}

	// The scan again on a second interface: the same flows, not new ones.
	for _, e := range rows[:25] {
		e.Iface = "br0"
		rows = append(rows, e)
	}

	// A SYN flood: 30 sources against one service.
	for i := range 30 {
		rows = append(rows, synRow(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String(), "10.0.0.5", 80, tcpFlagSYN))
	}

	// Noise: completed handshakes and a couple of unanswered SYNs.
	for range 50 {
		rows = append(rows, synRow("192.0.2.1", "10.0.0.5", 443, tcpFlagSYN|tcpFlagACK))
	}

	rows = append(rows, synRow("192.0.2.2", "10.0.0.6", 22, tcpFlagSYN))

	got := halfOpenSummary(rows)

	for _, want := range []string{
		"scan from 203.0.113.7 (25 flows, 25 targets on 1 host)",
		"SYN flood on 10.0.0.5:80 (30 flows from 30 sources)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary missing %q:\n%s", want, got)
		}
	}

	if strings.Contains(got, "192.0.2") {
		t.Errorf("summary reports routine traffic:\n%s", got)
	}

	if s := halfOpenSummary(rows[len(rows)-51:]); s != "" {
		t.Errorf("summary without suspects = %q, want empty", s)
	}
}
