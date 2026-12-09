// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// mkTcStatkey is a test helper that builds a tcStatkey from human-readable
// fields, hiding the nested anonymous structs that mirror the C union layout
// of in6_addr.
func mkTcStatkey(src, dst netip.Addr, srcPort, dstPort uint16, proto uint8) tcStatkey {
	var k tcStatkey

	k.Srcip.In6U.U6Addr8 = src.As16()
	k.Dstip.In6U.U6Addr8 = dst.As16()
	k.SrcPort = srcPort
	k.DstPort = dstPort
	k.Proto = proto

	return k
}

// mkTcFlowkey mirrors mkTcStatkey for the 5-tuple flowkey used to index the
// flow_app_proto map.
func mkTcFlowkey(src, dst netip.Addr, srcPort, dstPort uint16, proto uint8) tcFlowkey {
	var k tcFlowkey

	k.Srcip.In6U.U6Addr8 = src.As16()
	k.Dstip.In6U.U6Addr8 = dst.As16()
	k.SrcPort = srcPort
	k.DstPort = dstPort
	k.Proto = proto

	return k
}

func TestStatkeyToFlowkey(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddr("10.0.0.1")
	dst := netip.MustParseAddr("10.0.0.2")

	cases := []struct {
		name      string
		inProto   uint8
		wantProto uint8
	}{
		{"TCP passthrough", protoTCPNum, protoTCPNum},
		{"UDP passthrough", 17, 17},
		{"ICMPv4 passthrough", 1, 1},
		{"TCP retransmit remapped to TCP", protoTCPRetx, protoTCPNum},
		{"ARP synthetic passthrough", 254, 254},
	}

	for _, c := range cases {
		key := mkTcStatkey(src, dst, 4242, 80, c.inProto)
		// Set non-zero fields that should NOT carry over to flowkey.
		key.Pid = 999
		key.Cgroupid = 0xdeadbeef
		key.Comm = [16]int8{'a', 'b', 'c'}

		fk := statkeyToFlowkey(key)

		if fk.Proto != c.wantProto {
			t.Errorf("%s: Proto = %d, want %d", c.name, fk.Proto, c.wantProto)
		}

		if fk.Srcip.In6U.U6Addr8 != key.Srcip.In6U.U6Addr8 {
			t.Errorf("%s: Srcip not copied", c.name)
		}

		if fk.Dstip.In6U.U6Addr8 != key.Dstip.In6U.U6Addr8 {
			t.Errorf("%s: Dstip not copied", c.name)
		}

		if fk.SrcPort != 4242 || fk.DstPort != 80 {
			t.Errorf("%s: ports = (%d, %d), want (4242, 80)", c.name, fk.SrcPort, fk.DstPort)
		}

		// Pad must be zero: kernel compares map keys byte-for-byte.
		if fk.Pad != [3]uint8{} {
			t.Errorf("%s: Pad must be zero, got %v", c.name, fk.Pad)
		}
	}
}

func TestSumPerCPUValue(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		in          []tcStatvalue
		wantPackets uint64
		wantBytes   uint64
	}{
		{"nil slice", nil, 0, 0},
		{"empty slice", []tcStatvalue{}, 0, 0},
		{
			name:        "single CPU",
			in:          []tcStatvalue{{Packets: 10, Bytes: 1500}},
			wantPackets: 10,
			wantBytes:   1500,
		},
		{
			name: "four CPUs",
			in: []tcStatvalue{
				{Packets: 1, Bytes: 100},
				{Packets: 2, Bytes: 200},
				{Packets: 3, Bytes: 300},
				{Packets: 4, Bytes: 400},
			},
			wantPackets: 10,
			wantBytes:   1000,
		},
		{
			name: "some CPUs zero",
			in: []tcStatvalue{
				{Packets: 0, Bytes: 0},
				{Packets: 5, Bytes: 500},
				{Packets: 0, Bytes: 0},
			},
			wantPackets: 5,
			wantBytes:   500,
		},
	}

	for _, c := range cases {
		got := sumPerCPUValue(c.in)
		if got.Packets != c.wantPackets || got.Bytes != c.wantBytes {
			t.Errorf("%s: got {%d, %d}, want {%d, %d}",
				c.name, got.Packets, got.Bytes, c.wantPackets, c.wantBytes)
		}
	}
}

func TestInternComm(t *testing.T) {
	t.Parallel()

	const name = "nginx"

	var a, b [16]int8

	for i, c := range []byte(name) {
		a[i] = int8(c)
		b[i] = int8(c)
	}

	sa := internComm(a)
	sb := internComm(b)

	if sa != name {
		t.Errorf("internComm: got %q, want %q", sa, name)
	}

	if sa != sb {
		t.Errorf("internComm: equal inputs returned different strings %q != %q", sa, sb)
	}

	// Distinct input → distinct output; same input must hit the cache.
	var c [16]int8

	for i, ch := range []byte("redis") {
		c[i] = int8(ch)
	}

	sc := internComm(c)
	if sc != "redis" {
		t.Errorf("internComm: got %q, want %q", sc, "redis")
	}

	sc2 := internComm(c)
	if sc != sc2 {
		t.Errorf("internComm: second call returned different string %q != %q", sc, sc2)
	}

	// NULL terminator must be respected on intern as well.
	var zeroed [16]int8
	if got := internComm(zeroed); got != "" {
		t.Errorf("internComm(zero) = %q, want empty", got)
	}
}

func TestAddStatsPrimaryLookup(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddr("10.0.0.1")
	dst := netip.MustParseAddr("10.0.0.2")

	key := mkTcStatkey(src, dst, 51200, 443, 17) // UDP
	val := tcStatvalue{Packets: 5, Bytes: 1000}

	fk := mkTcFlowkey(src, dst, 51200, 443, 17)
	appByFlow := map[tcFlowkey]uint8{fk: appProtoQUIC}

	stats := addStats(nil, key, val, appByFlow, 1.0)
	if len(stats) != 1 {
		t.Fatalf("len(stats) = %d, want 1", len(stats))
	}

	e := stats[0]

	if e.AppProto != "QUIC" {
		t.Errorf("AppProto = %q, want %q", e.AppProto, "QUIC")
	}

	if e.Proto != "UDP" {
		t.Errorf("Proto = %q, want %q", e.Proto, "UDP")
	}

	if e.SrcIP != src || e.DstIP != dst {
		t.Errorf("IPs = (%s, %s), want (%s, %s)", e.SrcIP, e.DstIP, src, dst)
	}

	if !e.SrcIP.Is4() {
		t.Errorf("SrcIP not unmapped to v4: %s", e.SrcIP)
	}

	if e.Bytes != 1000 || e.Packets != 5 {
		t.Errorf("counters = (%d, %d), want (1000, 5)", e.Bytes, e.Packets)
	}

	// Bitrate = 8 * bytes / dur = 8000.
	if e.Bitrate != 8000 {
		t.Errorf("Bitrate = %g, want 8000", e.Bitrate)
	}
}

func TestAddStatsReverseDirectionTCP(t *testing.T) {
	t.Parallel()

	// Receive-direction key, but L7 cached under send-direction.
	local := netip.MustParseAddr("10.0.0.1")
	remote := netip.MustParseAddr("8.8.8.8")

	// Receive-direction key: 8.8.8.8:443 → 10.0.0.1:51200
	key := mkTcStatkey(remote, local, 443, 51200, protoTCPNum)
	val := tcStatvalue{Packets: 4, Bytes: 800}

	// Cache stored under send-direction key: 10.0.0.1:51200 → 8.8.8.8:443
	sendFK := mkTcFlowkey(local, remote, 51200, 443, protoTCPNum)
	appByFlow := map[tcFlowkey]uint8{sendFK: appProtoTLS}

	stats := addStats(nil, key, val, appByFlow, 1.0)
	if stats[0].AppProto != "TLS" {
		t.Errorf("reverse-direction lookup failed: AppProto = %q, want %q", stats[0].AppProto, "TLS")
	}
}

// A protocol recognised from one side only caches UNKNOWN for the other
// direction (packet modes sniff both); that row must still take the label.
func TestAddStatsReverseOverUnknown(t *testing.T) {
	t.Parallel()

	client := netip.MustParseAddr("10.0.0.1")
	server := netip.MustParseAddr("10.0.0.2")

	// The server's greeting identified MySQL; the client's reply did not.
	greetFK := mkTcFlowkey(server, client, 3306, 51200, protoTCPNum)
	replyFK := mkTcFlowkey(client, server, 51200, 3306, protoTCPNum)
	appByFlow := map[tcFlowkey]uint8{greetFK: appProtoMySQL, replyFK: appProtoUnknown}

	key := mkTcStatkey(client, server, 51200, 3306, protoTCPNum)
	if got := addStats(nil, key, tcStatvalue{Packets: 1, Bytes: 100}, appByFlow, 1.0)[0].AppProto; got != "MySQL" {
		t.Errorf("AppProto = %q, want MySQL from the reverse direction", got)
	}
}

func TestAddStatsReverseDirectionTCPRetransmit(t *testing.T) {
	t.Parallel()

	// Retransmit (proto=253) must remap to TCP (6) before reverse lookup.
	local := netip.MustParseAddr("10.0.0.1")
	remote := netip.MustParseAddr("8.8.8.8")

	key := mkTcStatkey(remote, local, 22, 60000, protoTCPRetx)
	val := tcStatvalue{Packets: 1, Bytes: 64}

	// Cache stored under send-direction with TCP (6), not 253.
	sendFK := mkTcFlowkey(local, remote, 60000, 22, protoTCPNum)
	appByFlow := map[tcFlowkey]uint8{sendFK: appProtoSSH}

	stats := addStats(nil, key, val, appByFlow, 1.0)
	if stats[0].AppProto != "SSH" {
		t.Errorf("retransmit reverse-direction lookup failed: AppProto = %q, want %q", stats[0].AppProto, "SSH")
	}

	// And the row itself reports TCP-RETX as proto (not remapped for display).
	if stats[0].Proto != "TCP-RETX" {
		t.Errorf("Proto = %q, want TCP-RETX", stats[0].Proto)
	}
}

// SRTT is found under the row's own key or, failing that, the reverse one
// (TC ingress rows), and a retransmit row shares its send row's entry.
func TestAddStatsSRTT(t *testing.T) { //nolint:paralleltest // sets the package-level rttByFlow
	local := netip.MustParseAddr("10.0.0.1")
	remote := netip.MustParseAddr("8.8.8.8")

	saved := rttSnap.m
	t.Cleanup(func() { rttSnap.m = saved })

	rttSnap.m = map[tcFlowkey]uint32{
		mkTcFlowkey(local, remote, 60000, 443, protoTCPNum): 1234,
		mkTcFlowkey(remote, local, 443, 60000, protoTCPNum): 1250,
		mkTcFlowkey(local, remote, 60003, 443, protoTCPNum): 999, // egress only
	}

	val := tcStatvalue{Packets: 1, Bytes: 64}

	for _, tc := range []struct {
		name string
		key  tcStatkey
		want uint32
	}{
		{"send", mkTcStatkey(local, remote, 60000, 443, protoTCPNum), 1234},
		{"receive", mkTcStatkey(remote, local, 443, 60000, protoTCPNum), 1250},
		{"retransmit", mkTcStatkey(local, remote, 60000, 443, protoTCPRetx), 1234},
		{"unknown flow", mkTcStatkey(local, remote, 60001, 443, protoTCPNum), 0},
		{"ingress via reverse", mkTcStatkey(remote, local, 443, 60003, protoTCPNum), 999},
	} {
		if got := addStats(nil, tc.key, val, nil, 1.0)[0].SRTTUs; got != tc.want {
			t.Errorf("%s: SRTTUs = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// Connect time is keyed local → remote; the reply row finds it reversed.
func TestAddStatsConnect(t *testing.T) { //nolint:paralleltest // sets the package-level connectSnap
	local := netip.MustParseAddr("10.0.0.1")
	remote := netip.MustParseAddr("8.8.8.8")

	saved := connectSnap.m
	t.Cleanup(func() { connectSnap.m = saved })

	connectSnap.m = map[tcFlowkey]uint32{mkTcFlowkey(local, remote, 60000, 443, protoTCPNum): 1003000}

	val := tcStatvalue{Packets: 1, Bytes: 64}

	for _, tc := range []struct {
		name string
		key  tcStatkey
		want uint32
	}{
		{"send", mkTcStatkey(local, remote, 60000, 443, protoTCPNum), 1003000},
		{"receive", mkTcStatkey(remote, local, 443, 60000, protoTCPNum), 1003000},
		{"unknown flow", mkTcStatkey(local, remote, 60001, 443, protoTCPNum), 0},
	} {
		if got := addStats(nil, tc.key, val, nil, 1.0)[0].ConnectUs; got != tc.want {
			t.Errorf("%s: ConnectUs = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// DNS info is stored client→server; both rows of the exchange get it, with
// the mean latency over matched responses only.
func TestAddStatsDNS(t *testing.T) { //nolint:paralleltest // sets the package-level dnsSnap
	client := netip.MustParseAddr("10.0.0.1")
	server := netip.MustParseAddr("10.0.0.53")

	saved := dnsSnap.m
	t.Cleanup(func() { dnsSnap.m = saved })

	dnsSnap.m = map[tcFlowkey]tcDnsinfo{
		mkTcFlowkey(client, server, 40000, 53, 17): {
			LatencySumNs: 3_000_000, Matched: 2, Responses: 3, Errors: 1, Rcode: 3,
		},
	}

	val := tcStatvalue{Packets: 1, Bytes: 64}

	for _, key := range []tcStatkey{
		mkTcStatkey(client, server, 40000, 53, 17), // query row
		mkTcStatkey(server, client, 53, 40000, 17), // response row
	} {
		e := addStats(nil, key, val, nil, 1.0)[0]
		if e.DNSResponses != 3 || e.DNSErrors != 1 || e.DNSRcode != dnsRcodeName(3) || e.DNSLatencyUs != 1500 {
			t.Errorf("%v:%d: got responses=%d errors=%d rcode=%q latency=%dus, want 3/1/NXDOMAIN/1500us",
				e.SrcIP, e.SrcPort, e.DNSResponses, e.DNSErrors, e.DNSRcode, e.DNSLatencyUs)
		}
	}
}

// NAT entries are joined forward as stored and, for reply rows, reversed.
func TestAddStatsNAT(t *testing.T) { //nolint:paralleltest // sets the package-level natSnap
	client := netip.MustParseAddr("192.0.2.10")
	vip := netip.MustParseAddr("198.51.100.1")
	pod := netip.MustParseAddr("10.244.0.7")

	saved := natSnap.m
	t.Cleanup(func() { natSnap.m = saved })

	var v natNatval

	v.Srcip.In6U.U6Addr8, v.Dstip.In6U.U6Addr8 = client.As16(), pod.As16()
	v.SrcPort, v.DstPort = 50000, 8080

	natSnap.m = map[natFlowkey]natNatval{natFlowkey(mkTcFlowkey(client, vip, 50000, 80, 6)): v}

	val := tcStatvalue{Packets: 1, Bytes: 64}

	fwd := addStats(nil, mkTcStatkey(client, vip, 50000, 80, 6), val, nil, 1.0)[0]
	if fwd.NatSrcIP != client || fwd.NatDstIP != pod || fwd.NatSrcPort != 50000 || fwd.NatDstPort != 8080 {
		t.Errorf("forward: nat = %v:%d -> %v:%d, want %v:50000 -> %v:8080",
			fwd.NatSrcIP, fwd.NatSrcPort, fwd.NatDstIP, fwd.NatDstPort, client, pod)
	}

	back := addStats(nil, mkTcStatkey(vip, client, 80, 50000, 6), val, nil, 1.0)[0]
	if back.NatSrcIP != pod || back.NatDstIP != client || back.NatSrcPort != 8080 || back.NatDstPort != 50000 {
		t.Errorf("reply: nat = %v:%d -> %v:%d, want %v:8080 -> %v:50000",
			back.NatSrcIP, back.NatSrcPort, back.NatDstIP, back.NatDstPort, pod, client)
	}

	if none := addStats(nil, mkTcStatkey(client, vip, 50001, 80, 6), val, nil, 1.0)[0]; none.NatSrcIP.IsValid() {
		t.Errorf("unrelated flow got a NAT annotation: %v", none.NatSrcIP)
	}
}

// TCP flags are a union, so per-CPU slots collapse with OR, not +.
func TestSumPerCPUValueORsTCPFlags(t *testing.T) {
	t.Parallel()

	got := sumPerCPUValue([]tcStatvalue{{Packets: 1, TcpFlags: 0x02}, {Packets: 2, TcpFlags: 0x12}, {Packets: 1}})
	if got.Packets != 4 || got.TcpFlags != 0x12 {
		t.Errorf("sum = %d packets, flags %#x; want 4, 0x12", got.Packets, got.TcpFlags)
	}
}

func TestAddStatsNoReverseForNonTCP(t *testing.T) {
	t.Parallel()

	// UDP miss must NOT trigger reverse lookup; both directions cached naturally.
	local := netip.MustParseAddr("10.0.0.1")
	remote := netip.MustParseAddr("8.8.8.8")

	key := mkTcStatkey(remote, local, 53, 51200, 17)
	val := tcStatvalue{Packets: 1, Bytes: 64}

	// Reverse cache entry exists, but UDP must NOT find it.
	reverseFK := mkTcFlowkey(local, remote, 51200, 53, 17)
	appByFlow := map[tcFlowkey]uint8{reverseFK: appProtoQUIC}

	stats := addStats(nil, key, val, appByFlow, 1.0)
	if stats[0].AppProto != "" {
		t.Errorf("UDP reverse-direction lookup leaked: AppProto = %q, want empty", stats[0].AppProto)
	}
}

func TestAddStatsMissNoCache(t *testing.T) {
	t.Parallel()

	key := mkTcStatkey(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 80, 8080, protoTCPNum)
	val := tcStatvalue{Packets: 1, Bytes: 100}

	stats := addStats(nil, key, val, map[tcFlowkey]uint8{}, 1.0)
	if stats[0].AppProto != "" {
		t.Errorf("no-cache: AppProto = %q, want empty", stats[0].AppProto)
	}

	stats = addStats(nil, key, val, nil, 1.0)
	if stats[0].AppProto != "" {
		t.Errorf("nil-cache: AppProto = %q, want empty", stats[0].AppProto)
	}
}

func TestAddStatsBitrate(t *testing.T) {
	t.Parallel()

	key := mkTcStatkey(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 1, 2, 6)

	// Half-second duration → bitrate doubles.
	stats := addStats(nil, key, tcStatvalue{Bytes: 1000}, nil, 0.5)
	if stats[0].Bitrate != 16000 {
		t.Errorf("Bitrate at 0.5s = %g, want 16000", stats[0].Bitrate)
	}

	// Zero bytes → zero bitrate, no division surprise.
	stats = addStats(nil, key, tcStatvalue{}, nil, 1.0)
	if stats[0].Bitrate != 0 {
		t.Errorf("zero-byte Bitrate = %g, want 0", stats[0].Bitrate)
	}

	// Bitrate must always be finite for finite inputs.
	if math.IsInf(stats[0].Bitrate, 0) || math.IsNaN(stats[0].Bitrate) {
		t.Errorf("non-finite bitrate for zero bytes: %g", stats[0].Bitrate)
	}
}

func TestAddStatsAppendsRatherThanReplaces(t *testing.T) {
	t.Parallel()

	key := mkTcStatkey(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 1, 2, 6)
	val := tcStatvalue{Packets: 1, Bytes: 100}

	stats := []statEntry{{Proto: "marker"}}
	stats = addStats(stats, key, val, nil, 1.0)

	if len(stats) != 2 {
		t.Fatalf("len(stats) = %d, want 2", len(stats))
	}

	if stats[0].Proto != "marker" {
		t.Errorf("existing entry clobbered: %+v", stats[0])
	}
}

func TestAddStatsPidAndCGroupPassthrough(t *testing.T) {
	t.Parallel()

	// cgroupid=0 short-circuits cGroupToPath; no /sys/fs/cgroup dependency.
	key := mkTcStatkey(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 1, 2, 6)
	key.Pid = 4242
	key.Cgroupid = 0

	for i, b := range []byte("curl") {
		key.Comm[i] = int8(b)
	}

	stats := addStats(nil, key, tcStatvalue{}, nil, 1.0)
	e := stats[0]

	if e.Pid != 4242 {
		t.Errorf("Pid = %d, want 4242", e.Pid)
	}

	if e.Comm != "curl" {
		t.Errorf("Comm = %q, want %q", e.Comm, "curl")
	}

	if e.CGroup != "" {
		t.Errorf("CGroup for id=0 must be empty, got %q", e.CGroup)
	}
}

func TestReadFlowAppProtoNilMap(t *testing.T) {
	t.Parallel()

	if got := readFlowAppProto(nil); got != nil {
		t.Errorf("readFlowAppProto(nil) = %v, want nil", got)
	}
}

func TestAddStatsL2(t *testing.T) {
	t.Parallel()

	var key tcStatkey

	key.Proto = protoL2Num
	key.SrcPort = 0x88CC // LLDP
	copy(key.Srcip.In6U.U6Addr8[:], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	copy(key.Dstip.In6U.U6Addr8[:], []byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})

	e := addStats(nil, key, tcStatvalue{Packets: 1, Bytes: 60}, nil, 1.0)[0]
	if e.Proto != protoL2 || e.SrcMAC != "02:00:00:00:00:01" || e.DstMAC != "01:80:c2:00:00:0e" {
		t.Errorf("L2 row = proto %q src %q dst %q", e.Proto, e.SrcMAC, e.DstMAC)
	}

	if e.SrcIP.IsValid() || e.DstIP.IsValid() {
		t.Errorf("L2 row has IPs %v -> %v, want none", e.SrcIP, e.DstIP)
	}
}

func TestConnFailJoinAndOrphanRows(t *testing.T) { //nolint:paralleltest // sets the package-level connFailSnap
	local, remote := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.1")

	saved := connFailSnap.m
	t.Cleanup(func() { connFailSnap.m = saved; clear(connFailHit) })

	clear(connFailHit)

	connFailSnap.m = map[tcFlowkey]kprobeConnfail{
		mkTcFlowkey(local, remote, 40000, 443, 6): {Reason: 2, Dir: 2}, // reset, has packets
		mkTcFlowkey(local, remote, 40001, 443, 6): {Reason: 1, Dir: 2}, // refused, never counted
	}

	// A receive row (remote → local) joins through the reverse key.
	rows := addStats(nil, mkTcStatkey(remote, local, 443, 40000, 6), tcStatvalue{Packets: 3, Bytes: 300}, nil, 1.0)
	if rows[0].ConnFail != "reset" {
		t.Errorf("joined row connFail = %q, want reset", rows[0].ConnFail)
	}

	rows = appendConnFails(rows)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want the counted one plus one for the refused connect", len(rows))
	}

	if o := rows[1]; o.ConnFail != "refused" || o.SrcPort != 40001 || o.Dir != dirToString(2) || o.Packets != 0 {
		t.Errorf("orphan row = %+v", o)
	}
}

func TestFlowRole(t *testing.T) { //nolint:paralleltest // sets the package-level roleSnap and localPortRange
	local, remote := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.1")

	saved, savedRange := roleSnap.m, localPortRange

	t.Cleanup(func() { roleSnap.m, localPortRange = saved, savedRange })

	// The kernel default, not this host's: where ip_local_port_range is
	// 1024-65535 every port below is ephemeral and the cases are moot.
	localPortRange = func() (uint16, uint16) { return 32768, 60999 }

	// Handshake roles, keyed local → remote; ports chosen to contradict
	// the heuristic, so a hit is visibly preferred over it.
	connected := mkTcFlowkey(local, remote, 443, 50000, protoTCPNum)
	accepted := mkTcFlowkey(local, remote, 50001, 443, protoTCPNum)
	roleSnap.m = map[tcFlowkey]uint8{connected: bpfRoleClient, accepted: bpfRoleServer}

	cases := []struct {
		name string
		fk   tcFlowkey
		want string
	}{
		{"we connected, send row", connected, roleClient},
		{"we connected, receive row", reverseFlowkey(connected), roleServer},
		{"we accepted, send row", accepted, roleServer},
		{"we accepted, receive row", reverseFlowkey(accepted), roleClient},
		{"ephemeral source", mkTcFlowkey(local, remote, 40000, 22, protoTCPNum), roleClient},
		{"ephemeral destination", mkTcFlowkey(local, remote, 53, 41000, protoUDPNum), roleServer},
		{"windows client port", mkTcFlowkey(remote, local, 63000, 8080, protoTCPNum), roleClient},
		{"both ephemeral", mkTcFlowkey(local, remote, 40000, 40001, protoTCPNum), ""},
		{"neither ephemeral", mkTcFlowkey(local, remote, 22, 443, protoTCPNum), ""},
		{"not TCP/UDP", mkTcFlowkey(local, remote, 40000, 22, 1), ""},
	}

	for _, c := range cases {
		if got := flowRole(c.fk, reverseFlowkey(c.fk)); got != c.want {
			t.Errorf("%s: role %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFlowClockStamp(t *testing.T) {
	t.Parallel()

	wall := time.Date(2026, 12, 8, 12, 0, 0, 500_000_000, time.UTC)
	c := flowClock{wall: wall, mono: 1000*time.Second + 500*time.Millisecond}

	e := statEntry{Bytes: 1000}
	c.stamp(&e, 990, 995)

	if want := wall.Add(-10 * time.Second).Truncate(time.Second); !e.FirstSeen.Equal(want) {
		t.Errorf("FirstSeen %v, want %v", e.FirstSeen, want)
	}

	if want := wall.Add(-5 * time.Second).Truncate(time.Second); !e.LastSeen.Equal(want) {
		t.Errorf("LastSeen %v, want %v", e.LastSeen, want)
	}

	if e.IdleSec != 5 || e.FlowBitrate != 8*1000/5 {
		t.Errorf("IdleSec %d FlowBitrate %v", e.IdleSec, e.FlowBitrate)
	}

	// One active second at most: floored at 1 s, never divided by zero.
	e = statEntry{Bytes: 10}
	c.stamp(&e, 1000, 1000)

	if e.FlowBitrate != 80 || e.IdleSec != 0 {
		t.Errorf("same-second flow: FlowBitrate %v IdleSec %d", e.FlowBitrate, e.IdleSec)
	}

	// Counted after the clock was read: now, not the future.
	e = statEntry{}
	c.stamp(&e, 0, 1001)

	if e.LastSeen.After(wall) || e.IdleSec != 0 || !e.FirstSeen.IsZero() || e.FlowBitrate != 0 {
		t.Errorf("future last-seen: %+v", e)
	}

	// Unknown clock or last-seen leaves the row untouched.
	e = statEntry{}
	flowClock{}.stamp(&e, 1, 2)
	c.stamp(&e, 1, 0)

	if !e.LastSeen.IsZero() || !e.FirstSeen.IsZero() {
		t.Errorf("stamped without a clock: %+v", e)
	}
}

func TestSumPerCPUValueMaxLastSeen(t *testing.T) {
	t.Parallel()

	got := sumPerCPUValue([]tcStatvalue{{LastSeen: 7}, {LastSeen: 0}, {LastSeen: 9}, {LastSeen: 3}})
	if got.LastSeen != 9 {
		t.Errorf("LastSeen %d, want 9", got.LastSeen)
	}
}

func TestInferRoles(t *testing.T) {
	t.Parallel()

	srv, c1, c2 := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	row := func(src, dst netip.Addr, sp, dp uint16, role string) statEntry {
		return statEntry{SrcIP: src, DstIP: dst, SrcPort: sp, DstPort: dp, Proto: protoTCP, Role: role}
	}

	stats := []statEntry{
		row(c1, srv, 5000, 8443, ""),
		row(srv, c1, 8443, 5000, ""),
		row(c2, srv, 6000, 8443, ""),
		row(c2, srv, 7000, 9000, "server"), // already decided: kept
		row(c1, c2, 7100, 7200, ""),        // one flow, no fan-in: unknown
	}
	inferRoles(stats)

	for i, want := range []string{roleClient, roleServer, roleClient, roleServer, ""} {
		if stats[i].Role != want {
			t.Errorf("row %d: role %q, want %q", i, stats[i].Role, want)
		}
	}
}

func TestAddStatsIface(t *testing.T) { //nolint:paralleltest // sets the package-level ifaceNames
	saved := ifaceNames

	t.Cleanup(func() { ifaceNames = saved })

	var key tcStatkey

	key.Proto = protoTCPNum
	key.Netns = 7 // TC/XDP: the interface index

	const name = "eth1"

	ifaceNames = map[uint32]string{7: name}

	if e := addStats(nil, key, tcStatvalue{Packets: 1}, nil, 1)[0]; e.Iface != name || e.Netns != 0 {
		t.Errorf("iface %q netns %d, want %s and 0", e.Iface, e.Netns, name)
	}

	key.Netns = 9 // not one of ours: the number

	if e := addStats(nil, key, tcStatvalue{Packets: 1}, nil, 1)[0]; e.Iface != "9" {
		t.Errorf("unknown ifindex named %q", e.Iface)
	}

	ifaceNames = nil // other modes: the slot is a namespace

	if e := addStats(nil, key, tcStatvalue{Packets: 1}, nil, 1)[0]; e.Iface != "" || e.Netns != 9 {
		t.Errorf("non-TC row: iface %q netns %d", e.Iface, e.Netns)
	}
}

// TC rows leave the root cgroup out (kernel sockets live there) and carry
// none at all when no v2 hierarchy was found.
func TestCgroupPathTC(t *testing.T) { //nolint:paralleltest // mutates ifaceNames, tcCgroups and the cgroup cache
	resetCgroupCacheState(t)

	savedIfaces, savedTC := ifaceNames, tcCgroups

	t.Cleanup(func() { ifaceNames, tcCgroups = savedIfaces, savedTC })

	const nginx = "/system.slice/nginx.service"

	cgroupInstall(map[uint64]string{1: "/", 42: nginx})

	ifaceNames, tcCgroups = map[uint32]string{2: "eth0"}, true

	if got := cgroupPath(42); got != nginx {
		t.Errorf("cgroupPath(42) = %q", got)
	}

	if got := cgroupPath(1); got != "" {
		t.Errorf("TC root cgroup = %q, want empty", got)
	}

	tcCgroups = false

	if got := cgroupPath(42); got != "" {
		t.Errorf("TC without v2 = %q, want empty", got)
	}

	ifaceNames = nil

	if got := cgroupPath(1); got != "/" {
		t.Errorf("KProbes root cgroup = %q, want /", got)
	}
}

// TTL min ignores CPUs that never saw an IP header (0), max and the IP
// marks merge across all of them.
func TestSumPerCPUValueIPMeta(t *testing.T) {
	t.Parallel()

	got := sumPerCPUValue([]tcStatvalue{
		{Packets: 1, TtlMin: 0, TtlMax: 0},
		{Packets: 1, TtlMin: 57, TtlMax: 58, Ipmeta: 46},
		{Packets: 1, TtlMin: 52, TtlMax: 57, Ipmeta: bpfIPMetaECT},
	})
	if got.TtlMin != 52 || got.TtlMax != 58 || got.Ipmeta != 46|bpfIPMetaECT {
		t.Errorf("got ttl %d-%d ipmeta %#x", got.TtlMin, got.TtlMax, got.Ipmeta)
	}

	e := addStats(nil, mkTcStatkey(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 1, 2, protoTCPNum), got, nil, 1.0)[0]
	if e.TTLMin != 52 || e.TTLMax != 58 || e.DSCP != 46 || e.ECN != ecnName(bpfIPMetaECT) {
		t.Errorf("row: ttl %d-%d dscp %d ecn %q", e.TTLMin, e.TTLMax, e.DSCP, e.ECN)
	}

	if ecnName(bpfIPMetaECT|bpfIPMetaCE) != "CE" || ecnName(0) != "" {
		t.Error("ecnName")
	}
}

// flow_tunnel is keyed by the outer flow as the BPF side saw it; each
// direction of an overlay flow records its own.
func TestAnnotateTunnel(t *testing.T) { //nolint:paralleltest // sets the package-level tunnelSnap
	vtep1, vtep2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")

	saved := tunnelSnap.m
	t.Cleanup(func() { tunnelSnap.m = saved })

	var ti tcTunnelinfo
	ti.Srcip.In6U.U6Addr8 = netip.MustParseAddr("::ffff:10.244.1.5").As16()
	ti.Dstip.In6U.U6Addr8 = netip.MustParseAddr("::ffff:10.244.2.7").As16()
	ti.SrcPort, ti.DstPort, ti.Proto, ti.Vni = 51000, 443, protoTCPNum, [3]uint8{0, 0x10, 0x01}

	tunnelSnap.m = map[tcFlowkey]tcTunnelinfo{mkTcFlowkey(vtep1, vtep2, 40000, 4789, protoUDPNum): ti}

	val := tcStatvalue{Packets: 1, Bytes: 100}

	e := addStats(nil, mkTcStatkey(vtep1, vtep2, 40000, 4789, protoUDPNum), val, nil, 1.0)[0]
	if e.InnerSrcIP != netip.MustParseAddr("10.244.1.5") || e.InnerDstPort != 443 || e.InnerProto != "TCP" || e.VNI != 4097 {
		t.Errorf("inner %v:%d -> %v:%d %s vni %d", e.InnerSrcIP, e.InnerSrcPort, e.InnerDstIP, e.InnerDstPort, e.InnerProto, e.VNI)
	}

	out := outputPlain([]statEntry{e}, false)
	if !strings.Contains(out, "inner: 10.244.1.5:51000 -> 10.244.2.7:443 TCP, vni: 4097") {
		t.Errorf("plain output: %s", out)
	}

	if e := addStats(nil, mkTcStatkey(vtep2, vtep1, 4789, 40000, protoUDPNum), val, nil, 1.0)[0]; e.InnerSrcIP.IsValid() {
		t.Error("reverse outer flow took the forward flow's inner tuple")
	}
}
