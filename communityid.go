// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha1" //nolint:gosec // the Community ID spec fixes SHA-1; it is an identifier, not a MAC
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
)

// --community-id: the Community ID v1 flow hash
// (https://github.com/corelight/community-id-spec), the same string Zeek,
// Suricata and Elastic attach to a connection, so rows can be joined with
// their logs. Both directions of a flow hash alike.

const (
	protoICMPNum   = 1
	protoICMP6Num  = 58
	protoSCTPNum   = 132
	communityIDVer = "1:"
)

// icmpCounterpart maps an ICMP type to its request/reply partner, which
// stands in for the destination port; types without one are one-way and
// keep their code there instead.
var (
	icmp4Counterpart = map[uint16]uint16{8: 0, 0: 8, 13: 14, 14: 13, 15: 16, 16: 15, 10: 9, 9: 10, 17: 18, 18: 17} //nolint:mnd // ICMP types
	icmp6Counterpart = map[uint16]uint16{
		128: 129, 129: 128, 133: 134, 134: 133, 135: 136, 136: 135, //nolint:mnd // ICMPv6 types
		130: 131, 131: 130, 139: 140, 140: 139, 144: 145, 145: 144, //nolint:mnd // ICMPv6 types
	}
)

// communityID hashes one flow; ICMP rows carry type/code in the port slots,
// as pktstat-bpf stores them. "" for rows without addresses (L2).
func communityID(seed uint16, src, dst netip.Addr, proto uint8, sport, dport uint16) string {
	if !src.IsValid() || !dst.IsValid() {
		return ""
	}

	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return ""
	}

	ports, oneWay := true, false

	switch proto {
	case protoTCPNum, protoUDPNum, protoSCTPNum:
	case protoICMPNum, protoICMP6Num:
		tbl := icmp4Counterpart
		if proto == protoICMP6Num {
			tbl = icmp6Counterpart
		}

		if c, ok := tbl[sport]; ok {
			dport = c
		} else {
			oneWay = true
		}
	default:
		ports = false
	}

	// Order the endpoints so both directions hash alike; one-way ICMP keeps
	// its own order, as its "ports" are not a pair.
	if !oneWay {
		if c := src.Compare(dst); c > 0 || (c == 0 && sport > dport) {
			src, dst, sport, dport = dst, src, dport, sport
		}
	}

	buf := make([]byte, 0, net.IPv6len*2+8) //nolint:mnd // seed, proto, pad, ports
	buf = binary.BigEndian.AppendUint16(buf, seed)
	buf = append(buf, src.AsSlice()...)
	buf = append(buf, dst.AsSlice()...)
	buf = append(buf, proto, 0)

	if ports {
		buf = binary.BigEndian.AppendUint16(buf, sport)
		buf = binary.BigEndian.AppendUint16(buf, dport)
	}

	sum := sha1.Sum(buf) //nolint:gosec // see import

	return communityIDVer + base64.StdEncoding.EncodeToString(sum[:])
}
