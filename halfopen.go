// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	// halfOpenMin is how many half-open flows one source or one target needs
	// before it is reported: a few unanswered SYNs (a dead peer, a blocked
	// port) are routine.
	halfOpenMin = 20
	// halfOpenTop caps how many sources and targets a report names.
	halfOpenTop = 3

	tcpFlagSYN = 0x02
	tcpFlagACK = 0x10
)

// halfOpenGroup is one source (a scan suspect) or one target (a SYN flood
// suspect) with its half-open flow count. spread counts the distinct
// destinations (ip:port) a source tried, or the distinct sources a target
// saw; hosts counts the distinct destination hosts of a source.
type halfOpenGroup struct {
	key    string
	flows  int
	spread int
	hosts  int
}

// isHalfOpen reports a TCP row that sent SYN but never ACK: its handshake
// never completed (unanswered, or answered with RST). A completed
// connection ORs ACK into both directions' rows, so it never matches.
// KProbes rows carry no flags and never match either.
func isHalfOpen(e *statEntry) bool {
	return e.Proto == protoTCP && e.TCPFlags&tcpFlagSYN != 0 && e.TCPFlags&tcpFlagACK == 0
}

// halfOpenGroups groups half-open rows by source and by target (ip:port),
// keeping those with at least halfOpenMin flows, busiest first.
func halfOpenGroups(rows []statEntry) ([]halfOpenGroup, []halfOpenGroup) {
	type acc struct {
		peers map[netip.AddrPort]struct{}
		hosts map[netip.Addr]struct{}
		flows int
	}

	bySrc := make(map[netip.Addr]*acc)
	byDst := make(map[netip.AddrPort]*acc)

	// A flow seen on several interfaces (bridge and port, --iface a,b) or in
	// both directions of a forward has one row each; count it once.
	seen := make(map[[2]netip.AddrPort]struct{})

	for i := range rows {
		e := &rows[i]
		if !isHalfOpen(e) {
			continue
		}

		src, dst := netip.AddrPortFrom(e.SrcIP, e.SrcPort), netip.AddrPortFrom(e.DstIP, e.DstPort)
		if _, dup := seen[[2]netip.AddrPort{src, dst}]; dup {
			continue
		}

		seen[[2]netip.AddrPort{src, dst}] = struct{}{}

		s := bySrc[e.SrcIP]
		if s == nil {
			s = &acc{peers: make(map[netip.AddrPort]struct{}), hosts: make(map[netip.Addr]struct{})}
			bySrc[e.SrcIP] = s
		}

		s.flows++
		s.peers[dst] = struct{}{}
		s.hosts[e.DstIP] = struct{}{}

		d := byDst[dst]
		if d == nil {
			d = &acc{peers: make(map[netip.AddrPort]struct{})}
			byDst[dst] = d
		}

		d.flows++
		d.peers[netip.AddrPortFrom(e.SrcIP, 0)] = struct{}{}
	}

	var scans, floods []halfOpenGroup

	for a, s := range bySrc {
		if s.flows >= halfOpenMin {
			scans = append(scans, halfOpenGroup{key: a.String(), flows: s.flows, spread: len(s.peers), hosts: len(s.hosts)})
		}
	}

	for a, d := range byDst {
		if d.flows >= halfOpenMin {
			floods = append(floods, halfOpenGroup{key: a.String(), flows: d.flows, spread: len(d.peers)})
		}
	}

	byFlows := func(a, b halfOpenGroup) int {
		return cmp.Or(cmp.Compare(b.flows, a.flows), strings.Compare(a.key, b.key))
	}

	slices.SortFunc(scans, byFlows)
	slices.SortFunc(floods, byFlows)

	return topRows(scans, halfOpenTop), topRows(floods, halfOpenTop)
}

// halfOpenSummary describes the half-open groups worth reporting, or ""
// when there are none. One source behind many targets is a scan; one
// target behind many sources (often spoofed) is a SYN flood.
func halfOpenSummary(rows []statEntry) string {
	scans, floods := halfOpenGroups(rows)
	if scans == nil && floods == nil {
		return ""
	}

	var parts []string

	for _, g := range scans {
		parts = append(parts, "scan from "+g.key+" ("+strconv.Itoa(g.flows)+" flows, "+
			strconv.Itoa(g.spread)+" targets on "+plural(g.hosts, "host")+")")
	}

	for _, g := range floods {
		parts = append(parts, "SYN flood on "+g.key+" ("+strconv.Itoa(g.flows)+" flows from "+
			plural(g.spread, "source")+")")
	}

	return "half-open TCP flows: " + strings.Join(parts, "; ")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}

	return strconv.Itoa(n) + " " + word + "s"
}

// warnHalfOpen prints the half-open summary on stderr, like the LRU-loss
// warning, so it never mixes with --json output.
func warnHalfOpen(rows []statEntry) {
	if s := halfOpenSummary(rows); s != "" {
		_, _ = fmt.Fprintln(os.Stderr, "Warning: "+s)
	}
}
