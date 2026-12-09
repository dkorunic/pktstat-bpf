// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
)

// dnsResponse is a response to "WWW.Example.com A" with a CNAME to
// edge.example.net (compressed against the question) and two A records.
var dnsResponse = []byte{
	0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
	// question: WWW.Example.com A IN (name at offset 12)
	3, 'W', 'W', 'W', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0x00, 0x01, 0x00, 0x01,
	// answer 1: ptr→12 CNAME IN ttl 60, rdata edge.<ptr→20 example.com>
	0xC0, 12, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0x00, 7, 4, 'e', 'd', 'g', 'e', 0xC0, 20,
	// answers 2, 3: ptr→12 A IN ttl 60 192.0.2.1 / 192.0.2.2
	0xC0, 12, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 4, 192, 0, 2, 1,
	0xC0, 12, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 4, 192, 0, 2, 2,
}

func TestDNSAnswers(t *testing.T) {
	t.Parallel()

	name, addrs := dnsAnswers(dnsResponse)
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}

	if name != "www.example.com" || !slices.Equal(addrs, want) {
		t.Fatalf("dnsAnswers = %q %v, want www.example.com %v", name, addrs, want)
	}

	// Cut inside the last record: the complete ones still count.
	if _, addrs := dnsAnswers(dnsResponse[:len(dnsResponse)-2]); len(addrs) != 1 {
		t.Errorf("truncated message gave %v, want only the first A", addrs)
	}
}

func TestDNSAnswersRejects(t *testing.T) {
	t.Parallel()

	loop := slices.Clone(dnsResponse)
	loop[12] = 0xC0 // question name points at itself
	loop[13] = 12

	escape := slices.Clone(dnsResponse)
	escape[13] = 0x1B // ESC in a label: never reaches a terminal

	for name, msg := range map[string][]byte{"pointer loop": loop, "control byte": escape, "short": dnsResponse[:11]} {
		if n, addrs := dnsAnswers(msg); n != "" || addrs != nil {
			t.Errorf("%s: got %q %v, want nothing", name, n, addrs)
		}
	}
}

func TestDNSEvent(t *testing.T) {
	t.Parallel()

	raw := make([]byte, dnsEventMeta, dnsEventMeta+20)
	binary.NativeEndian.PutUint32(raw, 14) // Ethernet header precedes the message
	binary.NativeEndian.PutUint16(raw[4:], 4)
	raw[6] = nameEvTLS
	copy(raw[24:], netip.MustParseAddr("::ffff:192.0.2.9").AsSlice()) // fk.dstip
	binary.NativeEndian.PutUint16(raw[42:], 443)                      // fk.dst_port
	raw[44] = protoTCPNum
	raw = append(raw, make([]byte, 14)...)
	raw = append(raw, 1, 2, 3, 4, 0, 0) // message, then perf alignment padding

	kind, fk, msg := dnsEvent(raw)
	if kind != nameEvTLS || bytesToAddr(fk.Dstip.In6U.U6Addr8) != netip.MustParseAddr("192.0.2.9") ||
		fk.DstPort != 443 || fk.Proto != protoTCPNum || !slices.Equal(msg, []byte{1, 2, 3, 4}) {
		t.Errorf("dnsEvent = %d %+v %v", kind, fk, msg)
	}

	binary.NativeEndian.PutUint16(raw[4:], 100) // claims more than was sent

	if _, _, msg := dnsEvent(raw); msg != nil {
		t.Errorf("overlong event gave %v, want nil", msg)
	}
}

// clientHello returns the first record a crypto/tls client sends for sni.
func clientHello(t *testing.T, sni string) []byte {
	t.Helper()

	c, s := net.Pipe()
	defer func() { _ = s.Close() }()

	go func() {
		_ = tls.Client(c, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}).HandshakeContext(t.Context()) //nolint:gosec // test peer
		_ = c.Close()
	}()

	buf := make([]byte, 1<<14)

	n, err := io.ReadAtLeast(s, buf, tlsRecordHdr)
	if err != nil {
		t.Fatal(err)
	}

	l := tlsRecordHdr + int(binary.BigEndian.Uint16(buf[3:]))
	for n < l {
		m, err := s.Read(buf[n:])
		if err != nil {
			t.Fatal(err)
		}

		n += m
	}

	return buf[:l]
}

func TestTLSSNI(t *testing.T) {
	t.Parallel()

	hello := clientHello(t, "Plc.Example.Test")

	if got := tlsSNI(hello); got != "plc.example.test" {
		t.Errorf("tlsSNI = %q", got)
	}

	// Every cut short of the name finds nothing; none panics.
	for i := range hello {
		if got := tlsSNI(hello[:i]); got != "" && got != "plc.example.test" {
			t.Errorf("cut at %d: %q", i, got)
		}
	}

	if got := tlsSNI(clientHello(t, "")); got != "" {
		t.Errorf("no SNI gave %q", got)
	}

	bad := slices.Clone(hello)
	bad[tlsRecordHdr] = 2 // ServerHello

	if got := tlsSNI(bad); got != "" {
		t.Errorf("ServerHello gave %q", got)
	}
}

func TestSNIHostNameRejectsControl(t *testing.T) {
	t.Parallel()

	ext := []byte{0, 6, tlsSNIHostName, 0, 3, 'a', 0x1b, 'b'}
	if got := sniHostName(ext); got != "" {
		t.Errorf("escape accepted: %q", got)
	}
}

func TestLearnNameTLS(t *testing.T) { //nolint:paralleltest // uses the package-level hostNames
	hello := clientHello(t, "sni.example.test")
	raw := make([]byte, dnsEventMeta+len(hello))
	copy(raw[dnsEventMeta:], hello)
	binary.NativeEndian.PutUint16(raw[4:], uint16(len(hello))) //nolint:gosec // test record
	raw[6] = nameEvTLS
	copy(raw[24:], netip.MustParseAddr("::ffff:198.51.100.4").AsSlice()) // fk.dstip: the server
	learnName(raw)

	if got := hostNames.get(netip.MustParseAddr("198.51.100.4")); got != "sni.example.test" {
		t.Errorf("learned %q", got)
	}
}

func TestHostCache(t *testing.T) { //nolint:paralleltest // uses the package-level hostNames
	a := netip.MustParseAddr("::ffff:192.0.2.7")
	hostNames.put("example.org", []netip.Addr{a})

	if got := hostNames.get(netip.MustParseAddr("192.0.2.7")); got != "example.org" {
		t.Errorf("mapped address not found unmapped: %q", got)
	}
}

func FuzzTLSSNI(f *testing.F) {
	f.Add([]byte{tlsHandshake, 3, 1, 0, 0, tlsClientHello})
	f.Fuzz(func(_ *testing.T, rec []byte) { tlsSNI(rec) })
}

func FuzzDNSAnswers(f *testing.F) {
	f.Add(dnsResponse)
	f.Fuzz(func(_ *testing.T, msg []byte) { dnsAnswers(msg) })
}

// paddedHello builds a ClientHello whose SNI follows pad bytes of a padding
// extension, as a shuffled post-quantum hello can put it past one segment.
func paddedHello(sni string, pad int) []byte {
	ext := binary.BigEndian.AppendUint16(nil, 21)         // padding
	ext = binary.BigEndian.AppendUint16(ext, uint16(pad)) //nolint:gosec // test sizes
	ext = append(ext, make([]byte, pad)...)

	name := binary.BigEndian.AppendUint16([]byte{tlsSNIHostName}, uint16(len(sni))) //nolint:gosec // test sizes
	name = append(name, sni...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(name))) //nolint:gosec // test sizes
	ext = binary.BigEndian.AppendUint16(ext, tlsExtSNI)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(list)+len(name))) //nolint:gosec // test sizes
	ext = append(append(ext, list...), name...)

	body := append([]byte{3, 3}, make([]byte, 32)...)            // legacy_version, random
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)               // no session id, one suite, null compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext))) //nolint:gosec // test sizes
	body = append(body, ext...)

	hs := append([]byte{tlsClientHello, 0}, binary.BigEndian.AppendUint16(nil, uint16(len(body)))...)           //nolint:gosec // test sizes
	rec := append([]byte{tlsHandshake, 3, 1}, binary.BigEndian.AppendUint16(nil, uint16(len(hs)+len(body)))...) //nolint:gosec // test sizes

	return append(append(rec, hs...), body...)
}

// tlsEvent wraps msg as a dns_event of kind for the flow to server.
func tlsEvent(kind uint8, server netip.Addr, msg []byte) []byte {
	raw := make([]byte, dnsEventMeta+len(msg))
	copy(raw[dnsEventMeta:], msg)
	binary.NativeEndian.PutUint16(raw[4:], uint16(len(msg))) //nolint:gosec // test record
	raw[6] = kind
	copy(raw[24:], netip.AddrFrom16(server.As16()).AsSlice())
	binary.NativeEndian.PutUint16(raw[42:], 443)
	raw[44] = protoTCPNum

	return raw
}

// A hello split across segments is named once the piece holding its SNI
// arrives, whichever piece that is.
func TestLearnNameTLSContinued(t *testing.T) { //nolint:paralleltest // uses the package-level hostNames, helloParts
	hello := paddedHello("late.example.test", 1500)
	if tlsSNI(hello[:1448]) != "" || tlsSNI(hello) != "late.example.test" {
		t.Fatal("test hello: SNI not past the first segment")
	}

	for i, cuts := range [][]int{{1448}, {536, 1072, 1400}, {1448, len(hello)}} {
		server := netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)})
		learnName(tlsEvent(nameEvTLS, server, hello[:cuts[0]]))

		if got := hostNames.get(server); got != "" {
			t.Fatalf("cuts %v: named %q from the first piece", cuts, got)
		}

		for j, c := range cuts {
			end := len(hello)
			if j+1 < len(cuts) {
				end = cuts[j+1]
			}

			learnName(tlsEvent(nameEvTLSCont, server, hello[c:end]))
		}

		if got := hostNames.get(server); got != "late.example.test" {
			t.Errorf("cuts %v: learned %q", cuts, got)
		}
	}

	if len(helloParts.m) != 0 {
		t.Errorf("%d hellos still held", len(helloParts.m))
	}

	// A continuation whose first piece never came is ignored.
	learnName(tlsEvent(nameEvTLSCont, netip.MustParseAddr("198.51.100.99"), hello[1448:]))

	if got := hostNames.get(netip.MustParseAddr("198.51.100.99")); got != "" {
		t.Errorf("orphan continuation named %q", got)
	}
}

// A continuation of TLS_HELLO_MAX bytes was capped, and the kernel stops
// following the hello there: it must not stay held, waiting for nothing.
func TestHelloPartsDropCappedPiece(t *testing.T) { //nolint:paralleltest // package-level helloParts
	hello := paddedHello("far.example.test", 6000)
	server := netip.MustParseAddr("198.51.100.77")

	t.Cleanup(func() { clear(helloParts.m) })

	learnName(tlsEvent(nameEvTLS, server, hello[:1448]))

	if len(helloParts.m) != 1 {
		t.Fatal("first piece not held")
	}

	learnName(tlsEvent(nameEvTLSCont, server, hello[1448:1448+tlsHelloMax]))

	if len(helloParts.m) != 0 {
		t.Error("hello still held after a capped piece")
	}
}

// Only hellos the kernel will follow are held: not a first piece at the
// TLS_HELLO_MAX cut, and nothing under KProbes, which has no hello_cont.
func TestHelloPartsStartOnlyFollowed(t *testing.T) { //nolint:paralleltest // package-level helloParts, helloFollowed
	hello := paddedHello("late.example.test", 3000)
	fk := tcFlowkey{SrcPort: 1}

	t.Cleanup(func() { helloFollowed = true; clear(helloParts.m) })

	helloParts.start(fk, hello[:tlsHelloMax])

	if len(helloParts.m) != 0 {
		t.Error("held a piece cut at TLS_HELLO_MAX")
	}

	helloFollowed = false

	helloParts.start(fk, hello[:1448])

	if len(helloParts.m) != 0 {
		t.Error("held a piece with no hello_cont to follow it")
	}

	helloFollowed = true

	helloParts.start(fk, hello[:1448])

	if len(helloParts.m) != 1 {
		t.Error("did not hold a followed piece")
	}
}
