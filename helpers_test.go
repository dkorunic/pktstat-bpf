// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"net/netip"
	"testing"
)

func TestIGMPTypeName(t *testing.T) {
	t.Parallel()

	const report = "report"

	for in, want := range map[uint16]string{
		0x11: "query", 0x12: report, 0x16: report, 0x22: report, 0x17: "leave", 0x30: "0x30",
	} {
		if got := igmpTypeName(in); got != want {
			t.Errorf("igmpTypeName(%#x) = %q, want %q", in, got, want)
		}
	}
}

func TestOSPFTypeName(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   uint16
		want string
	}{
		{1, "Hello"},
		{2, "DBDesc"},
		{3, "LSReq"},
		{4, "LSUpd"},
		{5, "LSAck"},
		{0, "0"},
		{6, "6"},
		{255, "255"},
	}

	for _, c := range cases {
		got := ospfTypeName(c.in)
		if got != c.want {
			t.Errorf("ospfTypeName(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestARPOpName(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   uint16
		want string
	}{
		{1, "request"},
		{2, "reply"},
		{3, "rev-req"},
		{4, "rev-reply"},
		{0, "0"},
		{5, "5"},
	}

	for _, c := range cases {
		got := arpOpName(c.in)
		if got != c.want {
			t.Errorf("arpOpName(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEtherTypeName(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   uint16
		want string
	}{
		{0x0800, "IPv4"},
		{0x86DD, "IPv6"},
		{0x6558, "TransEth"},
		{0x8847, "MPLS"},
		{0x8848, "MPLS-MC"},
		{0x0806, "ARP"},
		{0x88CC, "LLDP"},
		{0x1234, "0x1234"},
	}

	for _, c := range cases {
		got := etherTypeName(c.in)
		if got != c.want {
			t.Errorf("etherTypeName(0x%04x) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAppProtoToString(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   uint8
		want string
	}{
		{appProtoUnknown, ""},
		{appProtoHTTP, "HTTP"},
		{appProtoTLS, "TLS"},
		{appProtoQUIC, "QUIC"},
		{appProtoSSH, "SSH"},
		{appProtoRDP, "RDP"},
		{appProtoPostgres, "PostgreSQL"},
		{appProtoMQTT, "MQTT"},
		{appProtoWireGuard, "WireGuard"},
		{appProtoMemcached, "Memcached"},
		{99, ""},
		{255, ""},
	}

	for _, c := range cases {
		got := appProtoToString(c.in)
		if got != c.want {
			t.Errorf("appProtoToString(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestProtoToString(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   uint8
		want string
	}{
		{"HOPOPT (0)", 0, "HOPOPT"},
		{"ICMPv4", 1, "ICMPv4"},
		{"IGMP", 2, "IGMP"},
		{"TCP", 6, "TCP"},
		{"UDP", 17, "UDP"},
		{"GRE", 47, "GRE"},
		{"IPSEC-ESP", 50, "IPSEC-ESP"},
		{"IPSEC-AH", 51, "IPSEC-AH"},
		{"IPv6-ICMP", 58, "IPv6-ICMP"},
		{"OSPFIGP", 89, "OSPFIGP"},
		{"SCTP", 132, "SCTP"},
		{"L2 synthetic", 252, "L2"},
		{"TCP-RETX synthetic", 253, "TCP-RETX"},
		{"ARP synthetic", 254, "ARP"},
		// Unregistered values fall through to "Unknown".
		{"unassigned 7", 7, "Unknown"},
		// 255 is IANA-Reserved and never emitted by the BPF side.
		{"reserved 255", 255, "Unknown"},
		{"unassigned 200", 200, "Unknown"},
		{"unassigned 251", 251, "Unknown"},
	}

	for _, c := range cases {
		got := protoToString(c.in)
		if got != c.want {
			t.Errorf("%s: protoToString(%d) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestBytesToAddr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   [16]byte
		want string
		// is4 reports whether the result should be the 4-byte IPv4 form.
		is4 bool
	}{
		{
			name: "IPv4-mapped 192.168.1.1 unmaps to v4",
			in:   [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 1},
			want: "192.168.1.1",
			is4:  true,
		},
		{
			name: "IPv4-mapped 10.0.0.2 unmaps to v4",
			in:   [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2},
			want: "10.0.0.2",
			is4:  true,
		},
		{
			name: "all-zero stays as ::",
			in:   [16]byte{},
			want: "::",
			is4:  false,
		},
		{
			name: "native IPv6 link-local",
			in:   [16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55},
			want: "fe80::211:22ff:fe33:4455",
			is4:  false,
		},
		{
			name: "IPv4-mapped 0.0.0.0 still unmaps (FFFF marker present)",
			in:   [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0},
			want: "0.0.0.0",
			is4:  true,
		},
	}

	for _, c := range cases {
		got := bytesToAddr(c.in)
		if got.String() != c.want {
			t.Errorf("%s: bytesToAddr(%v) = %s, want %s", c.name, c.in, got, c.want)
		}

		if got.Is4() != c.is4 {
			t.Errorf("%s: Is4() = %v, want %v (got %s)", c.name, got.Is4(), c.is4, got)
		}

		// Sanity: the result must round-trip through netip.ParseAddr.
		if _, err := netip.ParseAddr(got.String()); err != nil {
			t.Errorf("%s: result %q does not parse: %v", c.name, got, err)
		}
	}
}

func TestTCPFlagsString(t *testing.T) {
	t.Parallel()

	for flags, want := range map[uint8]string{
		0: "", 0x02: "SYN", 0x12: "SYN|ACK", 0x11: "FIN|ACK", 0x04: "RST", 0xff: "FIN|SYN|RST|PSH|ACK|URG|ECE|CWR",
	} {
		if got := tcpFlagsString(flags); got != want {
			t.Errorf("tcpFlagsString(%#x) = %q, want %q", flags, got, want)
		}
	}
}

func TestDNSRcodeName(t *testing.T) {
	t.Parallel()

	for rcode, want := range map[uint8]string{0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 10: "NOTZONE", 15: "RCODE15"} {
		if got := dnsRcodeName(rcode); got != want {
			t.Errorf("dnsRcodeName(%d) = %q, want %q", rcode, got, want)
		}
	}
}

func TestL2TypeName(t *testing.T) {
	t.Parallel()

	cases := []struct {
		want        string
		etype, dsap uint16
	}{
		{"LLDP", 0x88CC, 0},
		{"LLC/STP", ethPLLC, 0x42},
		{"LLC/0x6", ethPLLC, 0x06},
		{"LLC", ethPLLC, 0},        // --drops: no DSAP
		{"PROFINET", 0x8892, 0x42}, // DSAP only applies to LLC
	}

	for _, c := range cases {
		if got := l2TypeName(c.etype, c.dsap); got != c.want {
			t.Errorf("l2TypeName(0x%04x, 0x%02x) = %q, want %q", c.etype, c.dsap, got, c.want)
		}
	}
}

func TestMacFromKey(t *testing.T) {
	t.Parallel()

	if got := macFromKey([16]byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E}); got != "01:80:c2:00:00:0e" {
		t.Errorf("macFromKey = %q", got)
	}

	if got := macFromKey([16]byte{}); got != "" {
		t.Errorf("macFromKey(zero) = %q, want empty", got)
	}
}

// Local users choose process and cgroup names: no control byte, escape
// sequence or invalid UTF-8 may reach a terminal or a Prometheus label.
func TestSafeText(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"nginx":           "nginx",
		"":                "",
		"a b~":            "a b~",
		"\x1b[2Jowned":    `\x1b[2Jowned`,
		"tab\tnl\n":       `tab\x09nl\x0a`,
		"bad\xffutf8\x7f": `bad\xffutf8\x7f`,
		"café":            `caf\xc3\xa9`,
	} {
		if got := safeText(in); got != want {
			t.Errorf("safeText(%q) = %q, want %q", in, got, want)
		}
	}

	var comm [16]int8
	for i, c := range []byte("\x1b]0;x\x07") {
		comm[i] = int8(c) //nolint:gosec // reinterpreting the byte, as the kernel's char is
	}

	if got := internComm(comm); got != `\x1b]0;x\x07` {
		t.Errorf("internComm left %q unescaped", got)
	}
}
