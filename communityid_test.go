// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"net/netip"
	"testing"
)

// The vectors are the spec's own baseline (community-id-spec,
// baseline/baseline_deflt.json and baseline_seed1.json), so the hash is
// held to what Zeek and Suricata produce, not to a re-derivation. Each
// baseline ICMP entry gives the type and its port equivalent, which reads
// back the same as type/code here.
func TestCommunityIDBaseline(t *testing.T) {
	t.Parallel()

	for _, v := range []struct {
		seed         uint16
		saddr, daddr string
		proto        uint8
		sport, dport uint16
		want         string
	}{
		{0, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 135, 136, "1:dGHyGvjMfljg6Bppwm3bg0LO8TY="},
		{0, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 136, 135, "1:dGHyGvjMfljg6Bppwm3bg0LO8TY="},
		{0, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 135, 136, "1:zavyT/cezQr1fmImYCwYnMXbgck="},
		{0, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 136, 135, "1:zavyT/cezQr1fmImYCwYnMXbgck="},
		{0, "3ffe:501:1800:2345::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 3, 0, "1:2ObVBgIn28oZvibYZhZMBgh7WdQ="},
		{0, "3ffe:501:410:0:2c0:dfff:fe47:33e", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 1, 4, "1:hLZd0XGWojozrvxqE0dWB1iM6R0="},
		{0, "3ffe:507:0:1:200:86ff:fe05:80da", "3ffe:501:0:1001::2", 58, 128, 129, "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg="},
		{0, "3ffe:501:0:1001::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 129, 128, "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg="},
		{0, "fe80::200:86ff:fe05:80da", "ff02::2", 58, 133, 134, "1:hO+sN4H+MG5MY/8hIrXPqc4ZQz0="},
		{0, "fe80::260:97ff:fe07:69ea", "ff02::1", 58, 134, 133, "1:pkvHqCL88/tg1k4cPigmZXUtL00="},
		{0, "192.168.0.89", "192.168.0.1", 1, 8, 0, "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="},
		{0, "192.168.0.1", "192.168.0.89", 1, 0, 8, "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="},
		{0, "10.0.0.1", "10.0.0.2", 1, 11, 0, "1:YHxtAirCG//0OzkcVAukqKQN9xM="},
		{0, "2001:470:e5bf:dead:4957:2174:e82c:4887", "2607:f8b0:400c:c03::1a", 6, 63943, 25, "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="},
		{0, "2607:f8b0:400c:c03::1a", "2001:470:e5bf:dead:4957:2174:e82c:4887", 6, 25, 63943, "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="},
		{0, "192.168.170.8", "192.168.170.56", 132, 7, 7, "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs="},
		{0, "192.168.170.56", "192.168.170.8", 132, 7, 7, "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs="},
		{0, "128.232.110.120", "66.35.250.204", 6, 34855, 80, "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
		{0, "66.35.250.204", "128.232.110.120", 6, 80, 34855, "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
		{0, "192.168.1.52", "8.8.8.8", 17, 54585, 53, "1:d/FP5EW3wiY1vCndhwleRRKHowQ="},
		{0, "8.8.8.8", "192.168.1.52", 17, 53, 54585, "1:d/FP5EW3wiY1vCndhwleRRKHowQ="},
		{0, "10.1.12.1", "10.1.12.2", 46, 0, 0, "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw="},
		{0, "10.1.12.2", "10.1.12.1", 46, 0, 0, "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw="},
		{1, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 135, 136, "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY="},
		{1, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 136, 135, "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY="},
		{1, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 135, 136, "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM="},
		{1, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 136, 135, "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM="},
		{1, "3ffe:501:1800:2345::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 3, 0, "1:lVEtCZpYu84Xqaa++3lXFyuu2n4="},
		{1, "3ffe:501:410:0:2c0:dfff:fe47:33e", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 1, 4, "1:W8MHwXpWzpoSTD+cGcaJr4u0ys8="},
		{1, "3ffe:507:0:1:200:86ff:fe05:80da", "3ffe:501:0:1001::2", 58, 128, 129, "1:GfZxjAkDk2MkegpBYHV6tadtFXQ="},
		{1, "3ffe:501:0:1001::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 129, 128, "1:GfZxjAkDk2MkegpBYHV6tadtFXQ="},
		{1, "fe80::200:86ff:fe05:80da", "ff02::2", 58, 133, 134, "1:L7Ka0ZMYu+J3bL4ulW2PrqyXNo8="},
		{1, "fe80::260:97ff:fe07:69ea", "ff02::1", 58, 134, 133, "1:K/ee5UCqAMAQXDorP5nSa2CGLjc="},
		{1, "192.168.0.89", "192.168.0.1", 1, 8, 0, "1:03g6IloqVBdcZlPyX8r0hgoE7kA="},
		{1, "192.168.0.1", "192.168.0.89", 1, 0, 8, "1:03g6IloqVBdcZlPyX8r0hgoE7kA="},
		{1, "10.0.0.1", "10.0.0.2", 1, 11, 0, "1:XjUibYHaafLQ3pxQeiMI8g25q20="},
		{1, "2001:470:e5bf:dead:4957:2174:e82c:4887", "2607:f8b0:400c:c03::1a", 6, 63943, 25, "1:eJYTW6AOzFLlSUoESovMjnu7rMw="},
		{1, "2607:f8b0:400c:c03::1a", "2001:470:e5bf:dead:4957:2174:e82c:4887", 6, 25, 63943, "1:eJYTW6AOzFLlSUoESovMjnu7rMw="},
		{1, "192.168.170.8", "192.168.170.56", 132, 7, 7, "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg="},
		{1, "192.168.170.56", "192.168.170.8", 132, 7, 7, "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg="},
		{1, "128.232.110.120", "66.35.250.204", 6, 34855, 80, "1:3V71V58M3Ksw/yuFALMcW0LAHvc="},
		{1, "66.35.250.204", "128.232.110.120", 6, 80, 34855, "1:3V71V58M3Ksw/yuFALMcW0LAHvc="},
		{1, "192.168.1.52", "8.8.8.8", 17, 54585, 53, "1:Q9We8WO3piVF8yEQBNJF4uiSVrI="},
		{1, "8.8.8.8", "192.168.1.52", 17, 53, 54585, "1:Q9We8WO3piVF8yEQBNJF4uiSVrI="},
		{1, "10.1.12.1", "10.1.12.2", 46, 0, 0, "1:rYir8gphR31noO9iDRQmF/BteEI="},
		{1, "10.1.12.2", "10.1.12.1", 46, 0, 0, "1:rYir8gphR31noO9iDRQmF/BteEI="},
	} {
		got := communityID(v.seed, netip.MustParseAddr(v.saddr), netip.MustParseAddr(v.daddr), v.proto, v.sport, v.dport)
		if got != v.want {
			t.Errorf("seed %d %s:%d -> %s:%d proto %d: got %s, want %s",
				v.seed, v.saddr, v.sport, v.daddr, v.dport, v.proto, got, v.want)
		}
	}
}

// pktstat-bpf stores IPv4 as mapped IPv6; the hash must use the 4-byte form.
func TestCommunityIDMappedV4(t *testing.T) {
	t.Parallel()

	v4 := communityID(0, netip.MustParseAddr("128.232.110.120"), netip.MustParseAddr("66.35.250.204"), protoTCPNum, 34855, 80)
	mapped := communityID(0, netip.MustParseAddr("::ffff:128.232.110.120"), netip.MustParseAddr("::ffff:66.35.250.204"), protoTCPNum, 34855, 80)

	if v4 != mapped || v4 == "" {
		t.Errorf("mapped %q != v4 %q", mapped, v4)
	}

	if got := communityID(0, netip.Addr{}, netip.Addr{}, protoTCPNum, 1, 2); got != "" {
		t.Errorf("L2 row: got %q, want empty", got)
	}
}

// ARP rows carry IPs but are no IP flow; they get no Community ID.
func TestCommunityIDSkipsARP(t *testing.T) { //nolint:paralleltest // sets withCommunityID
	saved := withCommunityID
	withCommunityID = true

	t.Cleanup(func() { withCommunityID = saved })

	e := statEntry{SrcIP: netip.MustParseAddr("192.0.2.1"), DstIP: netip.MustParseAddr("192.0.2.2")}

	nameHosts(&e, protoARPNum)

	if e.CommunityID != "" {
		t.Errorf("ARP row got Community ID %q", e.CommunityID)
	}

	nameHosts(&e, protoUDPNum)

	if e.CommunityID == "" {
		t.Error("UDP row got no Community ID")
	}
}
