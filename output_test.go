// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Shared test literals; repeated inline they trip goconst across the package.
const (
	testSrcIP     = "10.0.0.1"
	testDstIP     = "10.0.0.2"
	testComm      = "curl"
	testThreshold = "100Mbps"
	testPPS       = "50k"
)

// mkEntry constructs a minimal statEntry for outputPlain tests.
// commField is the plain-output comm label the process-info tests look for.
const commField = "comm: "

func mkEntry(proto string, srcPort, dstPort uint16) statEntry {
	return statEntry{
		SrcIP:   netip.MustParseAddr(testSrcIP),
		DstIP:   netip.MustParseAddr(testDstIP),
		Proto:   proto,
		SrcPort: srcPort,
		DstPort: dstPort,
		Packets: 1,
		Bytes:   100,
		Bitrate: 800.0,
	}
}

func TestOutputPlainIGMP(t *testing.T) {
	t.Parallel()

	out := outputPlain([]statEntry{mkEntry(protoIGMP, 0x11, 3), mkEntry(protoIGMP, 0x30, 0)}, false)

	for _, want := range []string{"type: query, v3", "type: 0x30\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	b, err := json.Marshal(new(mkEntry(protoIGMP, 0x17, 2)))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(b), `"igmpType":"leave"`) || !strings.Contains(string(b), `"igmpVersion":2`) {
		t.Errorf("IGMP JSON missing type/version: %s", b)
	}
}

func TestFlowFilterSCTPPorts(t *testing.T) {
	t.Parallel()

	match, err := buildFlowFilter("", "36412", "")
	if err != nil {
		t.Fatal(err)
	}

	if !match(mkEntry(protoSCTP, 50000, 36412)) {
		t.Error("--port did not match an SCTP row")
	}

	if match(mkEntry(protoIGMP, 36412, 0)) {
		t.Error("--port matched IGMP, whose port slots are not ports")
	}
}

func TestOutputPlainIPsecESP(t *testing.T) {
	t.Parallel()

	// SPI = 0xA1B2C3D4 → src_port=0xA1B2, dst_port=0xC3D4
	out := outputPlain([]statEntry{mkEntry("IPSEC-ESP", 0xA1B2, 0xC3D4)}, false)

	for _, want := range []string{
		"proto: IPSEC-ESP",
		"src: 10.0.0.1",
		"dst: 10.0.0.2",
		"spi: 0xa1b2c3d4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("outputPlain missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainAnnotations(t *testing.T) {
	t.Parallel()

	e := mkEntry("UDP", 40000, 53)
	e.TCPFlags = 0x12
	e.SRTTUs = 1500
	e.ConnectUs = 1003000
	e.DNSRcode, e.DNSResponses, e.DNSErrors, e.DNSLatencyUs = dnsRcodeName(3), 3, 1, 2500
	e.NatSrcIP, e.NatDstIP = netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.244.0.7")
	e.NatSrcPort, e.NatDstPort = 40000, 5353

	out := outputPlain([]statEntry{e}, false)

	for _, want := range []string{
		"flags: SYN|ACK", "srtt: 1.5ms", "connect: 1.003s", "dns: NXDOMAIN", "dnsErrors: 1/3", "dnsLatency: 2.5ms",
		"nat: 192.0.2.1:40000 -> 10.244.0.7:5353",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("outputPlain missing %q in:\n%s", want, out)
		}
	}

	js, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	for _, want := range []string{
		`"tcpFlags":"SYN|ACK"`, `"srttUs":1500`, `"connectUs":1003000`, `"dnsRcode":"NXDOMAIN"`, `"dnsLatencyUs":2500`,
		`"natDstIp":"10.244.0.7"`, `"natDstPort":5353`,
	} {
		if !strings.Contains(string(js), want) {
			t.Errorf("JSON missing %s in %s", want, js)
		}
	}

	// An unannotated row grows no new keys.
	plain, err := json.Marshal(new(mkEntry("UDP", 1, 2)))
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	for _, absent := range []string{"tcpFlags", "srttUs", "dns", "nat"} {
		if strings.Contains(string(plain), absent) {
			t.Errorf("unannotated JSON has %q: %s", absent, plain)
		}
	}
}

func TestOutputPlainIPsecAH(t *testing.T) {
	t.Parallel()

	out := outputPlain([]statEntry{mkEntry("IPSEC-AH", 0x1234, 0x5678)}, false)

	for _, want := range []string{
		"proto: IPSEC-AH",
		"spi: 0x12345678",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainGRE(t *testing.T) {
	t.Parallel()

	out := outputPlain([]statEntry{mkEntry("GRE", 0x0800, 0x0000)}, false)

	for _, want := range []string{
		"proto: GRE",
		"inner: IPv4",
		"flags: 0x0000",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainOSPF(t *testing.T) {
	t.Parallel()

	out := outputPlain([]statEntry{mkEntry("OSPFIGP", 1, 2)}, false)

	for _, want := range []string{
		"proto: OSPFIGP",
		"type: Hello",
		"v2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainARP(t *testing.T) {
	t.Parallel()

	out := outputPlain([]statEntry{mkEntry("ARP", 1, 0)}, false)

	for _, want := range []string{
		"proto: ARP",
		"op: request",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainTCPUnchanged(t *testing.T) {
	t.Parallel()

	out := outputPlain([]statEntry{mkEntry("TCP", 12345, 80)}, false)

	for _, want := range []string{
		"proto: TCP",
		"src: 10.0.0.1:12345",
		"dst: 10.0.0.2:80",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestStatEntryJSON_ESP(t *testing.T) {
	t.Parallel()

	e := mkEntry("IPSEC-ESP", 0xA1B2, 0xC3D4)

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	for _, want := range []string{
		`"proto":"IPSEC-ESP"`,
		`"srcPort":41394`,  // 0xA1B2 — preserved
		`"dstPort":50132`,  // 0xC3D4 — preserved
		`"spi":2712847316`, // 0xA1B2C3D4
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in JSON:\n%s", want, s)
		}
	}
}

func TestStatEntryJSON_ARP(t *testing.T) {
	t.Parallel()

	e := mkEntry("ARP", 1, 0)

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	if !strings.Contains(s, `"arpOp":"request"`) {
		t.Errorf("missing arpOp in:\n%s", s)
	}
}

func TestStatEntryJSON_OSPF(t *testing.T) {
	t.Parallel()

	e := mkEntry("OSPFIGP", 1, 2)

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	for _, want := range []string{
		`"ospfType":"Hello"`,
		`"ospfVersion":2`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestStatEntryJSON_GRE(t *testing.T) {
	t.Parallel()

	e := mkEntry("GRE", 0x0800, 0x1234)

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	for _, want := range []string{
		`"greInner":"IPv4"`,
		`"greFlags":4660`, // 0x1234
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in JSON:\n%s", want, s)
		}
	}
}

func TestOutputPlainAppProto(t *testing.T) {
	t.Parallel()

	e := mkEntry("TCP", 12345, 443)
	e.AppProto = "TLS"

	out := outputPlain([]statEntry{e}, false)

	for _, want := range []string{
		"proto: TCP",
		"l7: TLS",
		"src: 10.0.0.1:12345",
		"dst: 10.0.0.2:443",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainAppProtoEmptyOmitted(t *testing.T) {
	t.Parallel()

	e := mkEntry("TCP", 12345, 80)
	out := outputPlain([]statEntry{e}, false)

	if strings.Contains(out, "l7:") {
		t.Errorf("unexpected l7 field for unknown app proto:\n%s", out)
	}
}

func TestStatEntryJSON_AppProto(t *testing.T) {
	t.Parallel()

	e := mkEntry("UDP", 51200, 443)
	e.AppProto = "QUIC"

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	if !strings.Contains(s, `"appProto":"QUIC"`) {
		t.Errorf("missing appProto in JSON:\n%s", s)
	}
}

func TestStatEntryJSON_AppProtoOmittedWhenEmpty(t *testing.T) {
	t.Parallel()

	e := mkEntry("TCP", 12345, 80)

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	if strings.Contains(s, `"appProto"`) {
		t.Errorf("unexpected appProto field in TCP JSON:\n%s", s)
	}
}

func TestStatEntryJSON_TCPBackwardsCompat(t *testing.T) {
	t.Parallel()

	e := mkEntry("TCP", 12345, 80)

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	for _, mustNot := range []string{
		`"spi":`,
		`"arpOp":`,
		`"ospfType":`,
		`"greInner":`,
	} {
		if strings.Contains(s, mustNot) {
			t.Errorf("unexpected %q in TCP JSON:\n%s", mustNot, s)
		}
	}
}

func TestFormatBitrate(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   float64
		want string
	}{
		{"zero", 0, "0.00 bps"},
		{"sub-Kbps", 500, "500.00 bps"},
		{"just below Kbps", 999.99, "999.99 bps"},
		{"exact Kbps boundary", 1000, "1.00 Kbps"},
		{"mid-Kbps", 1500, "1.50 Kbps"},
		{"exact Mbps boundary", 1e6, "1.00 Mbps"},
		{"mid-Mbps", 1.5e6, "1.50 Mbps"},
		{"exact Gbps boundary", 1e9, "1.00 Gbps"},
		{"mid-Gbps", 2.5e9, "2.50 Gbps"},
		{"exact Tbps boundary", 1e12, "1.00 Tbps"},
		{"mid-Tbps", 2.5e12, "2.50 Tbps"},
		// Above Tbps still renders as Tbps (no Pbps tier).
		{"above Tbps", 1.5e15, "1500.00 Tbps"},
	}

	for _, c := range cases {
		got := formatBitrate(c.in)
		if got != c.want {
			t.Errorf("%s: formatBitrate(%g) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestAppendHex16(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   uint16
		want string
	}{
		{"zero pads to four chars", 0x0000, "0000"},
		{"small value pads", 0x000F, "000f"},
		{"mid value lowercase", 0xABCD, "abcd"},
		{"all-bits-set", 0xFFFF, "ffff"},
		{"boundary 0x0100", 0x0100, "0100"},
	}

	for _, c := range cases {
		got := string(appendHex16(nil, c.in))
		if got != c.want {
			t.Errorf("%s: appendHex16(nil, 0x%04x) = %q, want %q", c.name, c.in, got, c.want)
		}
	}

	// Append-to-existing-buffer behaviour.
	buf := []byte("0x")
	got := string(appendHex16(buf, 0x1234))

	if got != "0x1234" {
		t.Errorf("append to existing buf: got %q, want %q", got, "0x1234")
	}
}

func TestBsliceToString(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   []int8
		want string
	}{
		{"empty slice", []int8{}, ""},
		{"all zero", []int8{0, 0, 0, 0}, ""},
		{"trailing zeros trimmed", []int8{'a', 'b', 'c', 0, 0, 0}, "abc"},
		{"single zero at start", []int8{0, 'a', 'b'}, ""},
		{"no terminator full length", []int8{'h', 'i', '!'}, "hi!"},
		{"15-char comm (no terminator)", []int8{'s', 'y', 's', 't', 'e', 'm', 'd', '-', 'j', 'o', 'u', 'r', 'n', 'a', 'l'}, "systemd-journal"},
	}

	for _, c := range cases {
		got := bsliceToString(c.in)
		if got != c.want {
			t.Errorf("%s: bsliceToString(%v) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// makeSortFixtures returns three statEntry rows with distinct sortable values.
func makeSortFixtures() []statEntry {
	a := mkEntry("TCP", 1, 2)
	a.SrcIP = netip.MustParseAddr("10.0.0.3")
	a.DstIP = netip.MustParseAddr("10.0.0.30")
	a.Bitrate = 800
	a.Packets = 8
	a.Bytes = 100

	b := mkEntry("TCP", 3, 4)
	b.SrcIP = netip.MustParseAddr("10.0.0.1")
	b.DstIP = netip.MustParseAddr("10.0.0.10")
	b.Bitrate = 1600
	b.Packets = 4
	b.Bytes = 200

	c := mkEntry("TCP", 5, 6)
	c.SrcIP = netip.MustParseAddr("10.0.0.2")
	c.DstIP = netip.MustParseAddr("10.0.0.20")
	c.Bitrate = 400
	c.Packets = 12
	c.Bytes = 50

	return []statEntry{a, b, c}
}

func TestBitrateSort(t *testing.T) {
	t.Parallel()

	s := makeSortFixtures()
	bitrateSort(s)

	want := []float64{1600, 800, 400}
	for i, w := range want {
		if s[i].Bitrate != w {
			t.Errorf("bitrateSort: index %d has Bitrate=%g, want %g", i, s[i].Bitrate, w)
		}
	}
}

func TestPacketSort(t *testing.T) {
	t.Parallel()

	s := makeSortFixtures()
	packetSort(s)

	want := []uint64{12, 8, 4}
	for i, w := range want {
		if s[i].Packets != w {
			t.Errorf("packetSort: index %d has Packets=%d, want %d", i, s[i].Packets, w)
		}
	}
}

func TestBytesSort(t *testing.T) {
	t.Parallel()

	s := makeSortFixtures()
	bytesSort(s)

	want := []uint64{200, 100, 50}
	for i, w := range want {
		if s[i].Bytes != w {
			t.Errorf("bytesSort: index %d has Bytes=%d, want %d", i, s[i].Bytes, w)
		}
	}
}

func TestSrcIPSort(t *testing.T) {
	t.Parallel()

	s := makeSortFixtures()
	srcIPSort(s)

	want := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	for i, w := range want {
		if s[i].SrcIP.String() != w {
			t.Errorf("srcIPSort: index %d has SrcIP=%s, want %s", i, s[i].SrcIP, w)
		}
	}
}

func TestDstIPSort(t *testing.T) {
	t.Parallel()

	s := makeSortFixtures()
	dstIPSort(s)

	want := []string{"10.0.0.10", "10.0.0.20", "10.0.0.30"}
	for i, w := range want {
		if s[i].DstIP.String() != w {
			t.Errorf("dstIPSort: index %d has DstIP=%s, want %s", i, s[i].DstIP, w)
		}
	}
}

func TestSortStability_EmptyAndSingle(t *testing.T) {
	t.Parallel()

	// Empty input must be a no-op for every sort.
	for _, fn := range []func([]statEntry){bitrateSort, packetSort, bytesSort, srcIPSort, dstIPSort} {
		var empty []statEntry

		fn(empty)

		if len(empty) != 0 {
			t.Errorf("sort grew empty slice to %d", len(empty))
		}
	}

	// Single-element input must remain unchanged.
	single := []statEntry{mkEntry("TCP", 80, 80)}
	bitrateSort(single)

	if len(single) != 1 {
		t.Errorf("single-element sort lost element: len=%d", len(single))
	}
}

func TestOutputPlainEmpty(t *testing.T) {
	t.Parallel()

	out := outputPlain(nil, false)
	if out != "" {
		t.Errorf("outputPlain(nil) = %q, want empty string", out)
	}

	out = outputPlain([]statEntry{}, false)
	if out != "" {
		t.Errorf("outputPlain([]) = %q, want empty string", out)
	}
}

func TestOutputPlainMultipleEntries(t *testing.T) {
	t.Parallel()

	entries := []statEntry{
		mkEntry("TCP", 80, 8080),
		mkEntry("UDP", 53, 5353),
	}

	out := outputPlain(entries, false)
	if strings.Count(out, "\n") != 2 {
		t.Errorf("expected 2 newlines for 2 entries, got %d in:\n%s",
			strings.Count(out, "\n"), out)
	}

	for _, want := range []string{"proto: TCP", "proto: UDP", "10.0.0.1:80", "10.0.0.1:53"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainICMPv4(t *testing.T) {
	t.Parallel()

	// Echo request: type=8, code=0; encoded in srcPort/dstPort.
	out := outputPlain([]statEntry{mkEntry("ICMPv4", 8, 0)}, false)

	for _, want := range []string{
		"proto: ICMPv4",
		"src: 10.0.0.1",
		"dst: 10.0.0.2",
		"type: 8",
		"code: 0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	// Type/code must NOT be encoded as host:port.
	if strings.Contains(out, "10.0.0.1:8") {
		t.Errorf("ICMPv4 output incorrectly rendered host:port form:\n%s", out)
	}
}

func TestOutputPlainICMPv6(t *testing.T) {
	t.Parallel()

	// Neighbor Solicitation: type=135, code=0.
	out := outputPlain([]statEntry{mkEntry("IPv6-ICMP", 135, 0)}, false)

	for _, want := range []string{
		"proto: IPv6-ICMP",
		"type: 135",
		"code: 0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainShowProcessInfo(t *testing.T) {
	t.Parallel()

	e := mkEntry("TCP", 12345, 80)
	e.Pid = 4242
	e.Comm = "nginx"
	e.CGroup = "/system.slice/nginx.service"

	out := outputPlain([]statEntry{e}, true)

	for _, want := range []string{
		"pid: 4242",
		"comm: nginx",
		"cgroup: /system.slice/nginx.service",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOutputPlainShowProcessInfoOmitsZeroAndEmpty(t *testing.T) {
	t.Parallel()

	// Pid=0, Comm="", CGroup="" → each field omitted individually.
	e := mkEntry("TCP", 12345, 80)
	out := outputPlain([]statEntry{e}, true)

	for _, mustNot := range []string{"pid: ", commField, "cgroup: "} {
		if strings.Contains(out, mustNot) {
			t.Errorf("unexpected %q in:\n%s", mustNot, out)
		}
	}

	// One field set must not pull in the others.
	e.Pid = 99
	out = outputPlain([]statEntry{e}, true)

	if !strings.Contains(out, "pid: 99") {
		t.Errorf("missing pid in:\n%s", out)
	}

	for _, mustNot := range []string{commField, "cgroup: "} {
		if strings.Contains(out, mustNot) {
			t.Errorf("unexpected %q in:\n%s", mustNot, out)
		}
	}
}

func TestOutputPlainShowProcessInfoFalseSuppressesProcess(t *testing.T) {
	t.Parallel()

	// showProcessInfo=false hides pid/comm even when populated. A cgroup is
	// still shown: TC egress rows carry the sending socket's.
	e := mkEntry("TCP", 12345, 80)
	e.Pid = 4242
	e.Comm = "nginx"
	e.CGroup = "/system.slice/nginx.service"

	out := outputPlain([]statEntry{e}, false)

	for _, mustNot := range []string{"pid: ", commField} {
		if strings.Contains(out, mustNot) {
			t.Errorf("showProcessInfo=false leaked %q in:\n%s", mustNot, out)
		}
	}

	if !strings.Contains(out, "cgroup: /system.slice/nginx.service") {
		t.Errorf("cgroup missing in:\n%s", out)
	}
}

func TestStatEntryJSON_TCPIncludesIPs(t *testing.T) {
	t.Parallel()

	// Default-path encoding must still emit srcIp / dstIp keys.
	e := mkEntry("TCP", 80, 443)

	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	for _, want := range []string{
		`"srcIp":"10.0.0.1"`,
		`"dstIp":"10.0.0.2"`,
		`"proto":"TCP"`,
		`"srcPort":80`,
		`"dstPort":443`,
		`"bytes":100`,
		`"packets":1`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in JSON:\n%s", want, s)
		}
	}
}

// mkAggEntry builds a statEntry with the fields aggregation actually reads.
func mkAggEntry(proto, cgroup, comm string, pid int32, bytes, packets uint64) statEntry {
	return statEntry{
		SrcIP:   netip.MustParseAddr(testSrcIP),
		DstIP:   netip.MustParseAddr(testDstIP),
		Proto:   proto,
		CGroup:  cgroup,
		Comm:    comm,
		Pid:     pid,
		Bytes:   bytes,
		Packets: packets,
		Bitrate: float64(bytes) * 8,
	}
}

// flowsOf builds the *uint64 Flows field; nil means "unknown", which is what
// a totals-only run reports.
func flowsOf(n uint64) *uint64 { return new(n) }

// sameAgg compares two rows by value, dereferencing Flows so that pointer
// identity never decides the result.
func sameAgg(a, b aggEntry) bool {
	if a.Key != b.Key || a.Bytes != b.Bytes || a.Packets != b.Packets || a.Bitrate != b.Bitrate ||
		a.Pps != b.Pps {
		return false
	}

	switch {
	case a.Flows == nil && b.Flows == nil:
		return true
	case a.Flows == nil || b.Flows == nil:
		return false
	default:
		return *a.Flows == *b.Flows
	}
}

func TestAggregateStatsTotal(t *testing.T) {
	t.Parallel()

	in := []statEntry{
		mkAggEntry(protoTCP, "/a", testComm, 1, 100, 2),
		mkAggEntry(protoUDP, "/b", "dig", 2, 250, 3),
		mkAggEntry(protoTCP, "/a", testComm, 1, 650, 5),
	}

	got := aggregateStats(in, nil, 1)

	if len(got) != 1 {
		t.Fatalf("grand total must be exactly one row, got %d", len(got))
	}

	want := aggEntry{Bytes: 1000, Packets: 10, Bitrate: 8000, Pps: 10, Flows: flowsOf(3)}
	if !sameAgg(got[0], want) {
		t.Errorf("aggregateStats total = %+v, want %+v", got[0], want)
	}

	if got[0].Key != "" {
		t.Errorf("grand total must have an empty Key, got %q", got[0].Key)
	}
}

// A threshold script needs a zero row rather than an empty array when the
// capture window saw no traffic at all.
func TestAggregateStatsTotalEmptyInput(t *testing.T) {
	t.Parallel()

	got := aggregateStats(nil, nil, 1)

	if len(got) != 1 {
		t.Fatalf("empty input must still yield one total row, got %d", len(got))
	}

	if !sameAgg(got[0], aggEntry{Flows: flowsOf(0)}) {
		t.Errorf("empty input total = %+v, want an all-zero row", got[0])
	}
}

// Rates come from the summed counters over dur, not from the rows' own
// Bitrate — which is what keeps them right for --interval delta rows.
func TestAggregateStatsRatesFromCounters(t *testing.T) {
	t.Parallel()

	const dur = 2.5

	in := make([]statEntry, 0, 3)
	for _, b := range []uint64{100, 250, 650} {
		in = append(in, statEntry{Bytes: b, Packets: 1, Bitrate: 12345}) // stale row rate
	}

	got := aggregateStats(in, nil, dur)[0]

	if want := 8 * float64(got.Bytes) / dur; got.Bitrate != want {
		t.Errorf("bitrate = %v, want %v (8*%d/%v)", got.Bitrate, want, got.Bytes, dur)
	}

	if want := 3 / dur; got.Pps != want {
		t.Errorf("pps = %v, want %v", got.Pps, want)
	}
}

func TestAggregateStatsGroupByProto(t *testing.T) {
	t.Parallel()

	keyOf, ok := aggKeyFunc("proto")
	if !ok {
		t.Fatal("aggKeyFunc(proto) not found")
	}

	in := []statEntry{
		mkAggEntry(protoTCP, "/a", testComm, 1, 100, 2),
		mkAggEntry(protoUDP, "/b", "dig", 2, 250, 3),
		mkAggEntry(protoTCP, "/a", testComm, 1, 650, 5),
	}

	got := aggregateStats(in, keyOf, 1)

	want := []aggEntry{
		{Key: protoTCP, Bytes: 750, Packets: 7, Bitrate: 6000, Pps: 7, Flows: flowsOf(2)},
		{Key: protoUDP, Bytes: 250, Packets: 3, Bitrate: 2000, Pps: 3, Flows: flowsOf(1)},
	}

	if len(got) != len(want) {
		t.Fatalf("got %d groups, want %d: %+v", len(got), len(want), got)
	}

	for i := range want {
		if !sameAgg(got[i], want[i]) {
			t.Errorf("group %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Rows whose grouping field is empty (TC/XDP has no cgroup attribution) must
// land under an explicit label, not under "" where omitempty would drop them.
func TestAggregateStatsGroupByUnknown(t *testing.T) {
	t.Parallel()

	keyOf, _ := aggKeyFunc("cgroup")

	got := aggregateStats([]statEntry{
		mkAggEntry(protoTCP, "", testComm, 1, 100, 2),
		mkAggEntry(protoUDP, "", "dig", 2, 50, 1),
	}, keyOf, 1)

	if len(got) != 1 || got[0].Key != aggUnknown {
		t.Fatalf("empty cgroup rows must group under %q, got %+v", aggUnknown, got)
	}

	if got[0].Bytes != 150 || got[0].Flows == nil || *got[0].Flows != 2 {
		t.Errorf("unknown group = %+v, want bytes 150 flows 2", got[0])
	}
}

// Go randomises map iteration, so equal-byte groups must be broken by key to
// keep output stable across runs.
func TestAggregateStatsDeterministicTieBreak(t *testing.T) {
	t.Parallel()

	keyOf, _ := aggKeyFunc("comm")

	in := []statEntry{
		mkAggEntry(protoTCP, "/a", "zsh", 1, 100, 1),
		mkAggEntry(protoTCP, "/a", "awk", 2, 100, 1),
		mkAggEntry(protoTCP, "/a", testComm, 3, 100, 1),
	}

	for range 32 {
		got := aggregateStats(in, keyOf, 1)

		if len(got) != 3 {
			t.Fatalf("got %d groups, want 3", len(got))
		}

		if got[0].Key != "awk" || got[1].Key != testComm || got[2].Key != "zsh" {
			t.Fatalf("tie-break not stable: %q, %q, %q", got[0].Key, got[1].Key, got[2].Key)
		}
	}
}

func TestAggKeyFuncAll(t *testing.T) {
	t.Parallel()

	e := mkAggEntry(protoTCP, "/sys/fs/cgroup/x", testComm, 42, 100, 2)
	e.SrcPort, e.DstPort = 40000, 443
	e.Dir = "out"
	e.Role = roleClient

	want := map[string]string{
		"cgroup":    "/sys/fs/cgroup/x",
		"comm":      testComm,
		"proto":     protoTCP,
		"pid":       "42",
		"srcip":     testSrcIP,
		"dstip":     testDstIP,
		"l7":        "",
		"srcport":   "40000/TCP",
		"dstport":   "443/TCP",
		"srcnet":    "10.0.0.0/24",
		"dstnet":    "10.0.0.0/24",
		"pair":      testSrcIP + " -> " + testDstIP,
		"srchost":   testSrcIP, // no --resolve name: the address
		"dsthost":   testDstIP,
		"connfail":  "",
		"dir":       "out",
		"pod":       "",
		"container": "",
		"service":   testDstIP + ":443/TCP",
		"iface":     "",
	}

	// aggregateKeys is the source of truth for the flag help text; every
	// advertised key must resolve and produce the documented field.
	for _, name := range aggregateKeys() {
		keyOf, ok := aggKeyFunc(name)
		if !ok {
			t.Errorf("advertised key %q does not resolve", name)

			continue
		}

		if got := keyOf(e); got != want[name] {
			t.Errorf("key %q = %q, want %q", name, got, want[name])
		}
	}

	if _, ok := aggKeyFunc("nosuchkey"); ok {
		t.Error("aggKeyFunc accepted an unknown key")
	}
}

func TestOutputAggPlainTotal(t *testing.T) {
	t.Parallel()

	out := outputAggPlain([]aggEntry{{Bytes: 1000, Packets: 10, Bitrate: 8000, Pps: 10, Flows: flowsOf(3)}})

	if want := "bitrate: 8.00 Kbps, pps: 10.00, packets: 10, bytes: 1000, flows: 3\n"; out != want {
		t.Errorf("outputAggPlain = %q, want %q", out, want)
	}

	if strings.Contains(out, "key:") {
		t.Errorf("grand total must not emit a key field: %q", out)
	}
}

func TestOutputAggPlainGrouped(t *testing.T) {
	t.Parallel()

	out := outputAggPlain([]aggEntry{
		{Key: protoTCP, Bytes: 750, Packets: 7, Bitrate: 6000, Pps: 7, Flows: flowsOf(2)},
		{Key: protoUDP, Bytes: 250, Packets: 3, Bitrate: 2000, Pps: 3, Flows: flowsOf(1)},
	})

	want := "key: TCP, bitrate: 6.00 Kbps, pps: 7.00, packets: 7, bytes: 750, flows: 2\n" +
		"key: UDP, bitrate: 2.00 Kbps, pps: 3.00, packets: 3, bytes: 250, flows: 1\n"

	if out != want {
		t.Errorf("outputAggPlain =\n%q\nwant\n%q", out, want)
	}
}

// marshalAggRow marshals one aggregate row and decodes it back into a generic
// map. Field *order* is not part of the JSON contract (and betteralign reorders
// the struct for GC-scan reasons), so assertions are on keys and values only.
func marshalAggRow(t *testing.T, e aggEntry) map[string]any {
	t.Helper()

	raw, err := json.Marshal([]aggEntry{e})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}

	// Always an array, so `jq '.[0].bytes'` works in every aggregate mode.
	if len(rows) != 1 {
		t.Fatalf("expected a 1-element array, got %s", raw)
	}

	return rows[0]
}

func TestAggEntryJSONShape(t *testing.T) {
	t.Parallel()

	total := marshalAggRow(t, aggEntry{Bytes: 1000, Packets: 10, Bitrate: 8000, Pps: 10, Flows: flowsOf(3)})

	for k, want := range map[string]float64{"bytes": 1000, "packets": 10, "bitrate": 8000, "pps": 10, "flows": 3} {
		if got, ok := total[k]; !ok || got != want {
			t.Errorf("total JSON %q = %v (present %v), want %v", k, got, ok, want)
		}
	}

	// The grand total carries no grouping key.
	if _, ok := total["key"]; ok {
		t.Errorf("total JSON must omit key, got %v", total)
	}

	grouped := marshalAggRow(t, aggEntry{Key: protoTCP, Bytes: 750, Packets: 7, Bitrate: 6000, Flows: flowsOf(2)})

	if got := grouped["key"]; got != protoTCP {
		t.Errorf("grouped JSON key = %v, want %v", got, protoTCP)
	}

	if got := grouped["bytes"]; got != float64(750) {
		t.Errorf("grouped JSON bytes = %v, want 750", got)
	}
}

// A totals-only run cannot know the flow count, so the field must be absent
// rather than reported as zero — zero is indistinguishable from "no traffic".
func TestOutputAggPlainTotalsOnlyOmitsFlows(t *testing.T) {
	t.Parallel()

	out := outputAggPlain([]aggEntry{{Bytes: 1000, Packets: 10, Bitrate: 8000, Pps: 10, Flows: nil}})

	if want := "bitrate: 8.00 Kbps, pps: 10.00, packets: 10, bytes: 1000\n"; out != want {
		t.Errorf("outputAggPlain = %q, want %q", out, want)
	}

	if strings.Contains(out, "flows") {
		t.Errorf("totals-only output must omit flows: %q", out)
	}
}

func TestAggEntryJSONOmitsUnknownFlows(t *testing.T) {
	t.Parallel()

	row := marshalAggRow(t, aggEntry{Bytes: 1000, Packets: 10, Bitrate: 8000, Flows: nil})

	if _, ok := row["flows"]; ok {
		t.Errorf("totals-only JSON must omit flows entirely, got %v", row)
	}

	if got := row["bytes"]; got != float64(1000) {
		t.Errorf("totals-only JSON bytes = %v, want 1000", got)
	}
}

// aggregateTotalsOnly gates the BPF fast path. --aggregate-by must never take
// it: grouping needs the per-flow rows that aggregate_only folds away.
//
// Not parallel: it mutates package-level flag state.
func TestAggregateTotalsOnly(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	origAggregate, origKeyFn := aggregate, aggregateKeyFn

	t.Cleanup(func() {
		aggregate, aggregateKeyFn = origAggregate, origKeyFn
	})

	protoKey, _ := aggKeyFunc("proto")

	tests := []struct {
		name      string
		keyFn     func(statEntry) string
		aggregate bool
		want      bool
	}{
		{name: "no aggregation", aggregate: false, keyFn: nil, want: false},
		{name: "grand total", aggregate: true, keyFn: nil, want: true},
		{name: "grouped", aggregate: true, keyFn: protoKey, want: false},
		{name: "grouped without aggregate", aggregate: false, keyFn: protoKey, want: false},
	}

	//nolint:paralleltest // subtests share mutated package-level flag globals
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flag := tt.aggregate
			aggregate = &flag
			aggregateKeyFn = tt.keyFn

			if got := aggregateTotalsOnly(); got != tt.want {
				t.Errorf("aggregateTotalsOnly() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseBitrate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want float64
	}{
		{name: "bare number is bps", in: "1000", want: 1000},
		{name: "zero", in: "0", want: 0},
		{name: "explicit bps", in: "1500bps", want: 1500},
		{name: "kbps", in: "10Kbps", want: 10_000},
		{name: "mbps", in: testThreshold, want: 100_000_000},
		{name: "gbps", in: "1Gbps", want: 1_000_000_000},
		{name: "tbps", in: "1Tbps", want: 1_000_000_000_000},
		{name: "fractional", in: "1.5Gbps", want: 1_500_000_000},
		{name: "lowercase", in: "100mbps", want: 100_000_000},
		{name: "uppercase", in: "100MBPS", want: 100_000_000},
		{name: "short unit", in: "2G", want: 2_000_000_000},
		{name: "space before unit", in: "8.00 Kbps", want: 8_000},
		{name: "surrounding space", in: "  " + testThreshold + "  ", want: 100_000_000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseBitrate(tt.in)
			if err != nil {
				t.Fatalf("parseBitrate(%q) returned error: %v", tt.in, err)
			}

			if got != tt.want {
				t.Errorf("parseBitrate(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// A bad threshold must be rejected at parse time; silently treating it as
// zero or infinity would either fire on every run or never fire at all.
func TestParseBitrateRejects(t *testing.T) {
	t.Parallel()

	for _, in := range []string{
		"", "   ", "abc", "Mbps", "-1", "-5Mbps", "NaN", "Inf", "+Inf", "1e999", "100Mb/s", "10 20",
	} {
		if got, err := parseBitrate(in); err == nil {
			t.Errorf("parseBitrate(%q) = %v, want an error", in, got)
		}
	}
}

// formatBitrate output must round-trip back through parseBitrate, which is
// what lets a user paste a printed figure in as a threshold.
func TestParseBitrateRoundTripsFormat(t *testing.T) {
	t.Parallel()

	for _, bps := range []float64{500, 8000, 100_000_000, 2_500_000_000, 3_000_000_000_000} {
		formatted := formatBitrate(bps)

		got, err := parseBitrate(formatted)
		if err != nil {
			t.Fatalf("parseBitrate(formatBitrate(%v)) = %q: %v", bps, formatted, err)
		}

		if got != bps {
			t.Errorf("round trip of %v via %q gave %v", bps, formatted, got)
		}
	}
}

func TestExceedsRate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		agg   []aggEntry
		limit float64
		want  bool
	}{
		{name: "no rows", agg: nil, limit: 100, want: false},
		{name: "under", agg: []aggEntry{{Bitrate: 99}}, limit: 100, want: false},
		{name: "exactly at limit is not exceeded", agg: []aggEntry{{Bitrate: 100}}, limit: 100, want: false},
		{name: "over", agg: []aggEntry{{Bitrate: 101}}, limit: 100, want: true},
		{name: "zero limit with traffic", agg: []aggEntry{{Bitrate: 1}}, limit: 0, want: true},
		{
			// The point of checking every row: one busy cgroup should trip the
			// threshold even though no other group is close.
			name:  "one grouped row over",
			agg:   []aggEntry{{Key: "a", Bitrate: 10}, {Key: "b", Bitrate: 500}, {Key: "c", Bitrate: 20}},
			limit: 100,
			want:  true,
		},
		{
			name:  "all grouped rows under",
			agg:   []aggEntry{{Key: "a", Bitrate: 10}, {Key: "b", Bitrate: 20}},
			limit: 100,
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := exceedsRate(tt.agg, tt.limit, aggBitrate); got != tt.want {
				t.Errorf("exceedsRate(%v, %v) = %v, want %v", tt.agg, tt.limit, got, tt.want)
			}
		})
	}
}

// emitAggregate is where the threshold wiring lives, so cover the guards that
// keep each threshold inert when its flag was never passed, and check that
// --top trimming the display never hides a row that is over the line.
//
// Not parallel: it mutates package-level flag globals.
func TestEmitAggregateThreshold(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	origExitOver, origBps, origJSON := exitOver, exitOverBps, jsonOutput
	origPPS, origPPSVal, origTop := exitOverPPS, exitOverPPSVal, topN

	t.Cleanup(func() {
		exitOver, exitOverBps, jsonOutput = origExitOver, origBps, origJSON
		exitOverPPS, exitOverPPSVal, topN = origPPS, origPPSVal, origTop
	})

	busy := aggEntry{Key: "busy", Bitrate: 50_000_000, Pps: 10, Bytes: 2, Packets: 2}
	hot := aggEntry{Key: "hot", Bitrate: 150_000_000, Pps: 90_000, Bytes: 1, Packets: 1}

	tests := []struct {
		name     string
		exitOver string
		exitPPS  string
		agg      []aggEntry
		limitBps float64
		limitPPS float64
		top      uint
		want     bool
	}{
		{name: "flags unset stay inert even at huge rates", agg: []aggEntry{hot}, want: false},
		{name: "under bitrate", exitOver: testThreshold, limitBps: 100_000_000, agg: []aggEntry{busy}, want: false},
		{name: "over bitrate", exitOver: testThreshold, limitBps: 100_000_000, agg: []aggEntry{hot}, want: true},
		{name: "under pps", exitPPS: testPPS, limitPPS: 50_000, agg: []aggEntry{busy}, want: false},
		{name: "over pps", exitPPS: testPPS, limitPPS: 50_000, agg: []aggEntry{hot}, want: true},
		{
			name: "pps checked even when bitrate is under", exitOver: testThreshold, limitBps: 1e12,
			exitPPS: testPPS, limitPPS: 50_000, agg: []aggEntry{hot}, want: true,
		},
		{
			name: "row cut by --top still trips", exitOver: testThreshold, limitBps: 100_000_000,
			agg: []aggEntry{busy, hot}, top: 1, want: true,
		},
	}

	//nolint:paralleltest // subtests share mutated package-level flag globals
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eo, ep, jo, top := tt.exitOver, tt.exitPPS, false, tt.top
			exitOver, exitOverBps, jsonOutput = &eo, tt.limitBps, &jo
			exitOverPPS, exitOverPPSVal, topN = &ep, tt.limitPPS, &top

			if got := emitAggregate(tt.agg); got != tt.want {
				t.Errorf("emitAggregate threshold = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParsePacketRate(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]float64{
		"50000": 50_000, testPPS: 50_000, "1.5M": 1_500_000, "50kpps": 50_000, "2 Mpps": 2_000_000,
	} {
		got, err := parsePacketRate(in)
		if err != nil || got != want {
			t.Errorf("parsePacketRate(%q) = %v, %v; want %v", in, got, err, want)
		}
	}

	// A bitrate pasted into the pps flag must not be read as 100 Mpps.
	for _, in := range []string{"100Mbps", "1kbps", "", "pps", "-5k"} {
		if got, err := parsePacketRate(in); err == nil {
			t.Errorf("parsePacketRate(%q) = %v, want an error", in, got)
		}
	}
}

func TestBuildFlowFilter(t *testing.T) {
	t.Parallel()

	tcp := statEntry{
		SrcIP: netip.MustParseAddr(testSrcIP), DstIP: netip.MustParseAddr("192.168.1.5"),
		Proto: protoTCP, SrcPort: 40000, DstPort: 443,
	}
	// ICMP packs type/code into the port fields; port 8 must not match type 8.
	icmp := statEntry{
		SrcIP: netip.MustParseAddr(testSrcIP), DstIP: netip.MustParseAddr("2001:db8::1"),
		Proto: protoICMPv4, SrcPort: 8, DstPort: 0,
	}

	tests := []struct {
		name, hosts, ports, protos string
		wantTCP, wantICMP          bool
	}{
		{name: "host matches src", hosts: "10.0.0.0/8", wantTCP: true, wantICMP: true},
		{name: "host matches dst", hosts: "192.168.1.5", wantTCP: true, wantICMP: false},
		{name: "sloppy prefix is masked", hosts: "192.168.1.77/24", wantTCP: true, wantICMP: false},
		{name: "v6 host", hosts: "2001:db8::/32", wantTCP: false, wantICMP: true},
		{name: "host list is OR", hosts: "172.16.0.0/12, 2001:db8::/32", wantTCP: false, wantICMP: true},
		{name: "port matches dst", ports: "443", wantTCP: true, wantICMP: false},
		{name: "port ignores icmp type", ports: "8", wantTCP: false, wantICMP: false},
		{name: "proto case-insensitive", protos: "tcp", wantTCP: true, wantICMP: false},
		{name: "flags AND together", hosts: "10.0.0.0/8", protos: "icmpv4", wantTCP: false, wantICMP: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			keep, err := buildFlowFilter(tt.hosts, tt.ports, tt.protos)
			if err != nil || keep == nil {
				t.Fatalf("buildFlowFilter: keep=%v err=%v", keep != nil, err)
			}

			if got := keep(tcp); got != tt.wantTCP {
				t.Errorf("tcp row kept = %v, want %v", got, tt.wantTCP)
			}

			if got := keep(icmp); got != tt.wantICMP {
				t.Errorf("icmp row kept = %v, want %v", got, tt.wantICMP)
			}
		})
	}

	if keep, err := buildFlowFilter(" ", "", ","); keep != nil || err != nil {
		t.Errorf("empty filters must yield a nil predicate, got keep=%v err=%v", keep != nil, err)
	}

	for _, bad := range [][3]string{{"10.0.0.300", "", ""}, {"10.0.0.0/33", "", ""}, {"", "70000", ""}, {"", "http", ""}} {
		if _, err := buildFlowFilter(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("buildFlowFilter(%q) accepted invalid input", bad)
		}
	}
}

func TestUnattributedShare(t *testing.T) {
	t.Parallel()

	rows := []statEntry{{Bytes: 300}, {Bytes: 600}}

	for _, tt := range []struct {
		total uint64
		want  float64
	}{
		{total: 0, want: 0},     // nothing counted yet
		{total: 900, want: 0},   // fully attributed
		{total: 850, want: 0},   // flows read after the total grew: never negative
		{total: 1000, want: .1}, // 100 bytes evicted
	} {
		if got := unattributedShare(tt.total, rows); got != tt.want {
			t.Errorf("unattributedShare(%d) = %v, want %v", tt.total, got, tt.want)
		}
	}
}

func TestTopRows(t *testing.T) {
	t.Parallel()

	rows := []int{1, 2, 3}

	if got := topRows(rows, 0); len(got) != 3 {
		t.Errorf("top 0 must keep all rows, got %v", got)
	}

	if got := topRows(rows, 2); len(got) != 2 || got[1] != 2 {
		t.Errorf("top 2 = %v, want [1 2]", got)
	}

	if got := topRows(rows, 10); len(got) != 3 {
		t.Errorf("top 10 of 3 = %v, want all", got)
	}
}

func TestFlowDeltas(t *testing.T) {
	t.Parallel()

	mk := func(port uint16, bytes, packets uint64) statEntry {
		return statEntry{Proto: protoTCP, SrcPort: port, Bytes: bytes, Packets: packets}
	}

	prev := make(map[flowID]flowCounters)

	// First interval: everything is new.
	got := flowDeltas([]statEntry{mk(1, 100, 1), mk(2, 50, 1)}, &prev, 1, false)
	if len(got) != 2 || got[0].Bytes != 100 || got[0].Bitrate != 800 {
		t.Fatalf("first interval = %+v", got)
	}

	// Second interval: flow 1 grew, flow 2 was idle (dropped), flow 3 is new.
	got = flowDeltas([]statEntry{mk(1, 250, 3), mk(2, 50, 1), mk(3, 10, 1)}, &prev, 2, false)
	if len(got) != 2 {
		t.Fatalf("idle flow must be dropped, got %+v", got)
	}

	if got[0].Bytes != 150 || got[0].Packets != 2 || got[0].Bitrate != 600 {
		t.Errorf("grown flow delta = %+v, want 150 bytes, 2 packets, 600 bps", got[0])
	}

	if got[1].SrcPort != 3 || got[1].Bytes != 10 {
		t.Errorf("new flow = %+v, want its full counters", got[1])
	}

	// A cgroup path that resolves between intervals (placeholder → real
	// path) is the same flow: identity is the cgroup id, not its text.
	a := mk(9, 100, 1)
	a.cgroupID, a.CGroup = 7, "cgroup-id: 7"
	flowDeltas([]statEntry{a}, &prev, 1, true)

	a.Bytes, a.Packets, a.CGroup = 130, 2, "/system.slice/x.service"
	if got := flowDeltas([]statEntry{a}, &prev, 1, true); len(got) != 1 || got[0].Bytes != 30 {
		t.Errorf("renamed cgroup flow = %+v, want a 30-byte delta", got)
	}

	// Third interval: flow 1 was evicted and re-created with a lower counter;
	// its whole value is new traffic, not a negative (wrapped) delta.
	got = flowDeltas([]statEntry{mk(1, 40, 1), mk(3, 10, 1)}, &prev, 1, false)
	if len(got) != 1 || got[0].Bytes != 40 {
		t.Errorf("re-created flow = %+v, want 40 bytes", got)
	}

	if _, ok := prev[flowID{Proto: protoTCP, SrcPort: 2}]; ok {
		t.Error("vanished flows must stop being tracked")
	}

	// An aborted (partial) read misses flow 3; it must stay tracked, or its
	// full counter would be replayed as new traffic next interval.
	flowDeltas([]statEntry{mk(1, 40, 1)}, &prev, 1, true)

	got = flowDeltas([]statEntry{mk(1, 40, 1), mk(3, 15, 2)}, &prev, 1, false)
	if len(got) != 1 || got[0].SrcPort != 3 || got[0].Bytes != 5 {
		t.Errorf("flow missed by a partial read = %+v, want a 5-byte delta", got)
	}
}

func TestAggKeysPortsAndNets(t *testing.T) {
	t.Parallel()

	if got := portKey(protoICMPv4, 8); got != "" {
		t.Errorf("ICMP has no ports, portKey = %q", got)
	}

	// Retransmits group with their connection, not apart from it.
	if got := portKey(protoRetx, 443); got != "443/TCP" {
		t.Errorf("retx portKey = %q, want 443/TCP", got)
	}

	retx := statEntry{
		Proto: protoRetx, Role: roleClient,
		DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443,
	}
	if got := serviceKey(retx); got != "192.0.2.1:443/TCP" {
		t.Errorf("retx serviceKey = %q, want 192.0.2.1:443/TCP", got)
	}

	if got := netKey(netip.MustParseAddr("2001:db8:1:2:3::4")); got != "2001:db8:1:2::/64" {
		t.Errorf("v6 netKey = %q", got)
	}

	if got := netKey(netip.Addr{}); got != "" {
		t.Errorf("zero addr netKey = %q, want empty (unknown)", got)
	}
}

func TestParseFlowFilterRejects(t *testing.T) {
	t.Parallel()

	if _, err := parseFlowFilter("", "", "tcp,nosuchproto", nil); !errors.Is(err, errUnknownProto) {
		t.Errorf("unknown proto: err = %v, want errUnknownProto", err)
	}

	hosts := strings.Repeat("10.0.0.1,", filterMaxNets) + "10.0.0.2"
	if _, err := parseFlowFilter(hosts, "", "", nil); !errors.Is(err, errTooManyHosts) {
		t.Errorf("%d hosts: err = %v, want errTooManyHosts", filterMaxNets+1, err)
	}
}

func TestParseFlowFilterPortRanges(t *testing.T) {
	t.Parallel()

	f, err := parseFlowFilter("", "53, 8000-8002 ,65535-65535", "", nil)
	if err != nil {
		t.Fatal(err)
	}

	want := []uint16{53, 8000, 8001, 8002, 65535}
	if len(f.ports) != len(want) {
		t.Errorf("ports = %v, want %v", f.ports, want)
	}

	for _, p := range want {
		if _, ok := f.ports[p]; !ok {
			t.Errorf("port %d missing from %v", p, f.ports)
		}
	}

	for _, bad := range []string{"9000-8000", "1-", "-5", "1-70000", "x"} {
		_, err = parseFlowFilter("", bad, "", nil)
		if err == nil {
			t.Errorf("--port %q: want error", bad)
		}
	}
}

func TestLookupProto(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]uint8{"tcp": 6, "Udp": 17, "ipv6-icmp": 58, "tcp-retx": 253, "arp": 254} {
		if _, got, ok := lookupProto(in); !ok || got != want {
			t.Errorf("lookupProto(%q) = %d, %v; want %d", in, got, ok, want)
		}
	}
}

// The BPF side compares statkey bytes (IPv4 stored as ::ffff:a.b.c.d) with
// pre-masked address/mask pairs, so IPv4 prefixes need the 96-bit mapped
// prefix added and the address must already be masked.
func TestFlowFilterBPFNets(t *testing.T) {
	t.Parallel()

	f, err := parseFlowFilter("192.168.7.9/16,2001:db8::/33", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}

	nets := f.bpfNets()

	v4 := nets[0]
	if want := netip.MustParseAddr("::ffff:192.168.0.0").As16(); v4.Addr != want {
		t.Errorf("v4 addr = %v, want %v", v4.Addr, want)
	}

	if !slices.Equal(v4.Mask[:14], slices.Repeat([]byte{0xff}, 14)) || v4.Mask[14] != 0 || v4.Mask[15] != 0 {
		t.Errorf("v4 /16 mask = %x, want 14 bytes of ff (96+16 bits)", v4.Mask)
	}

	v6 := nets[1]
	if v6.Mask[3] != 0xff || v6.Mask[4] != 0x80 || v6.Mask[5] != 0 {
		t.Errorf("v6 /33 mask = %x, want four 0xff bytes then 0x80", v6.Mask)
	}

	if nets[2] != (bpfFilterNet{}) {
		t.Error("unused slots must stay zero")
	}
}

func TestFlowFilterBPFBitmaps(t *testing.T) {
	t.Parallel()

	f, err := parseFlowFilter("", "0,65535,80", "udp,arp", nil)
	if err != nil {
		t.Fatal(err)
	}

	ports := f.bpfPorts()
	if ports[0] != 1 || ports[1] != 1<<(80-64) || ports[1023] != 1<<63 {
		t.Errorf("port bitmap words = %#x / %#x / %#x", ports[0], ports[1], ports[1023])
	}

	protos := f.bpfProtos()
	if protos[0] != 1<<17 || protos[3] != 1<<(254-192) {
		t.Errorf("proto bitmap = %#x", protos)
	}
}

func TestFlowFilterTCPIncludesRetx(t *testing.T) {
	t.Parallel()

	f, err := parseFlowFilter("", "", "tcp", nil)
	if err != nil {
		t.Fatal(err)
	}

	if !f.match(statEntry{Proto: protoRetx}) || f.match(statEntry{Proto: protoUDP}) {
		t.Error("--proto tcp must keep TCP-RETX rows and drop UDP")
	}

	if p := f.bpfProtos(); p[0] != 1<<protoTCPNum || p[3] != 1<<(protoTCPRetx-192) {
		t.Errorf("proto bitmap = %#x", p)
	}
}

func TestContainerKeys(t *testing.T) {
	t.Parallel()

	const id = "4f2a6c1d9e8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a29"

	for _, tt := range []struct{ path, pod, ctr string }{
		{
			path: "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1b2c3d4e_5f60_7182_93a4_b5c6d7e8f901.slice/cri-containerd-" + id + ".scope",
			pod:  "1b2c3d4e-5f60-7182-93a4-b5c6d7e8f901", ctr: id[:12],
		},
		{path: "/kubepods/besteffort/pod1b2c3d4e-5f60-7182-93a4-b5c6d7e8f901/" + id, pod: "1b2c3d4e-5f60-7182-93a4-b5c6d7e8f901", ctr: id[:12]},
		{path: "/system.slice/docker-" + id + ".scope", pod: "", ctr: id[:12]},
		{path: "/user.slice/user-1000.slice/session-3.scope", pod: "", ctr: ""},
		{path: "", pod: "", ctr: ""},
	} {
		if got := podFromCgroup(tt.path); got != tt.pod {
			t.Errorf("podFromCgroup(%q) = %q, want %q", tt.path, got, tt.pod)
		}

		if got := containerFromCgroup(tt.path); got != tt.ctr {
			t.Errorf("containerFromCgroup(%q) = %q, want %q", tt.path, got, tt.ctr)
		}
	}
}

func TestOutputPlainDir(t *testing.T) {
	t.Parallel()

	e := mkAggEntry(protoTCP, "", "", 0, 100, 1)
	e.Dir = "in"

	if out := outputPlain([]statEntry{e}, false); !strings.Contains(out, ", dir: in,") {
		t.Errorf("outputPlain lacks dir: %q", out)
	}

	e.Dir = ""
	if out := outputPlain([]statEntry{e}, false); strings.Contains(out, "dir:") {
		t.Errorf("unknown direction must be omitted: %q", out)
	}
}

func TestParseHostOrPrefixMapped(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"::ffff:172.16.0.0/108":  "172.16.0.0/12",
		"::ffff:10.1.2.3/128":    "10.1.2.3/32",
		"::ffff:192.168.1.7/120": "192.168.1.0/24",
	} {
		p, err := parseHostOrPrefix(in)
		if err != nil || p.String() != want {
			t.Errorf("parseHostOrPrefix(%q) = %v, %v; want %s", in, p, err, want)
		}
	}

	// The userland predicate must now agree with the BPF filter.
	keep, err := buildFlowFilter("::ffff:10.0.0.0/104", "", "")
	if err != nil {
		t.Fatal(err)
	}

	if !keep(statEntry{SrcIP: netip.MustParseAddr(testSrcIP), DstIP: netip.MustParseAddr("192.0.2.1")}) {
		t.Error("IPv4-mapped prefix must match plain IPv4 rows")
	}

	if _, err := parseHostOrPrefix("::ffff:0:0/90"); !errors.Is(err, errShortMappedPrefix) {
		t.Errorf("mapped prefix shorter than /96: err = %v, want errShortMappedPrefix", err)
	}
}

func TestSortAgg(t *testing.T) {
	t.Parallel()

	rows := func() []aggEntry {
		return []aggEntry{
			{Key: "b", Bytes: 300, Packets: 1},
			{Key: "c", Bytes: 200, Packets: 9},
			{Key: "a", Bytes: 100, Packets: 5},
		}
	}

	const byKey = "a,b,c"

	for idx, want := range map[int32]string{0: "b,c,a", 1: "c,a,b", 2: "b,c,a", 3: byKey, 6: byKey} {
		r := rows()
		sortAgg(r, idx)

		keys := make([]string, 0, len(r))
		for _, e := range r {
			keys = append(keys, e.Key)
		}

		if got := strings.Join(keys, ","); got != want {
			t.Errorf("sortAgg(idx %d) order = %q, want %q", idx, got, want)
		}
	}
}

func TestIntervalTimeField(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 8, 13, 0, 5, 0, time.UTC)

	for name, v := range map[string]any{
		"flow": &statEntry{Time: ts},
		"agg":  &aggEntry{Time: ts},
	} {
		b, err := json.Marshal(v)
		if err != nil || !strings.Contains(string(b), `"time":"2026-12-08T13:00:05Z"`) {
			t.Errorf("%s: %s, %v", name, b, err)
		}
	}

	for name, v := range map[string]any{"flow": &statEntry{}, "agg": &aggEntry{}} {
		b, err := json.Marshal(v)
		if err != nil || strings.Contains(string(b), `"time"`) {
			t.Errorf("%s without interval: %s, %v", name, b, err)
		}
	}
}

func TestOutputL2Row(t *testing.T) {
	t.Parallel()

	e := statEntry{
		Proto: protoL2, SrcMAC: "02:00:00:00:00:01", DstMAC: "01:80:c2:00:00:00",
		SrcPort: ethPLLC, DstPort: 0x42, Packets: 1, Bytes: 60,
	}

	if out := outputPlain([]statEntry{e}, false); !strings.Contains(out, "src: 02:00:00:00:00:01, dst: 01:80:c2:00:00:00, type: LLC/STP") {
		t.Errorf("outputPlain L2 row:\n%s", out)
	}

	js, err := json.Marshal(&e)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	for _, want := range []string{`"srcMac":"02:00:00:00:00:01"`, `"l2Type":"LLC/STP"`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("JSON missing %q in %s", want, js)
		}
	}

	if got := aggKeyFuncs["srcip"](e); got != e.SrcMAC {
		t.Errorf("srcip group key = %q, want the MAC", got)
	}
}

func TestFlowDeltasKeepsNewConnFail(t *testing.T) { //nolint:paralleltest // flowDeltas has no shared state, kept serial for clarity
	fail := mkEntry(protoTCP, 40000, 443)
	fail.Packets, fail.Bytes, fail.ConnFail = 0, 0, connFailName(1)

	prev := map[flowID]flowCounters{}

	if got := flowDeltas([]statEntry{fail}, &prev, 1, false); len(got) != 1 || got[0].ConnFail != "refused" {
		t.Fatalf("first interval: got %+v, want the refused connection", got)
	}

	if got := flowDeltas([]statEntry{fail}, &prev, 1, false); len(got) != 0 {
		t.Fatalf("second interval: got %d rows, want the failure reported once", len(got))
	}
}

func TestOutputResolveAndConnFail(t *testing.T) {
	t.Parallel()

	e := mkEntry(protoTCP, 40000, 443)
	e.DstHost, e.ConnFail = "example.com", connFailName(3)

	out := outputPlain([]statEntry{e}, false)
	for _, want := range []string{"dstHost: example.com", "connFail: timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("outputPlain missing %q in:\n%s", want, out)
		}
	}

	if got := aggKeyFuncs["dsthost"](e); got != "example.com" {
		t.Errorf("dsthost key = %q", got)
	}
}

// The TUI / filter searches what the table shows: names, MACs, interface and
// drop reason too, but never the "invalid IP" of an L2 row's empty address
// or the "0" of a row without a pid.
func TestRowMatchesText(t *testing.T) {
	t.Parallel()

	l2 := statEntry{Proto: protoL2, SrcMAC: "aa:bb:cc:00:11:22", DstMAC: "ff:ff:ff:ff:ff:ff"}
	ip := statEntry{
		Proto: protoTCP, SrcIP: netip.MustParseAddr("10.0.0.1"), DstIP: netip.MustParseAddr("10.0.0.2"),
		SrcPort: 51200, DstPort: 443, SrcHost: "client.example", DstHost: "api.github.com",
		Iface: "eth1", Reason: "NO_SOCKET",
	}

	cases := []struct {
		e      statEntry
		needle string
		want   bool
	}{
		{l2, "invalid", false},
		{l2, "aa:bb:cc", true},
		{ip, "github", true},
		{ip, "eth1", true},
		{ip, "no_socket", true},
		{ip, "10.0.0.2", true},
		{ip, "0", true}, // the addresses contain it
		{statEntry{Proto: protoL2}, "0", false},
	}

	for _, c := range cases {
		if got := rowMatchesText(c.e, c.needle); got != c.want {
			t.Errorf("rowMatchesText(%+v, %q) = %v, want %v", c.e, c.needle, got, c.want)
		}
	}
}
