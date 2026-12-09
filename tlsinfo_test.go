// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// serverHello returns the first record a crypto/tls server sends back to a
// client offering alpn, with the version range capped at maxVer.
func serverHello(t *testing.T, maxVer uint16, alpn []string) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	// client <-> (c1, s1) tap (c2, s2) <-> server; the tap keeps what the
	// server says first.
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()

	defer func() { _ = c1.Close(); _ = s1.Close(); _ = c2.Close(); _ = s2.Close() }()

	go func() {
		_ = tls.Server(s2, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: alpn, MaxVersion: maxVer}).HandshakeContext(t.Context())
	}()
	go func() {
		_ = tls.Client(c1, &tls.Config{InsecureSkipVerify: true, NextProtos: alpn, MaxVersion: maxVer}).HandshakeContext(t.Context()) //nolint:gosec // test peer
	}()
	go func() { _, _ = io.Copy(c2, s1) }()

	buf := make([]byte, 1<<14)

	n, err := io.ReadAtLeast(c2, buf, tlsRecordHdr)
	if err != nil {
		t.Fatal(err)
	}

	l := tlsRecordHdr + int(binary.BigEndian.Uint16(buf[3:]))
	for n < l {
		m, err := c2.Read(buf[n:])
		if err != nil {
			t.Fatal(err)
		}

		n += m
	}

	return buf[:l]
}

func TestParseServerHello(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name     string
		maxVer   uint16
		alpn     []string
		wantVer  string
		wantALPN string
	}{
		// TLS 1.3 moved the server's ALPN choice into EncryptedExtensions.
		{"TLS 1.3 h2", tls.VersionTLS13, []string{"h2", "http/1.1"}, "TLS 1.3", ""},
		{"TLS 1.2 h2", tls.VersionTLS12, []string{"h2", "http/1.1"}, "TLS 1.2", "h2"},
		{"TLS 1.2 no ALPN", tls.VersionTLS12, nil, "TLS 1.2", ""},
	} {
		rec := serverHello(t, c.maxVer, c.alpn)

		ti, ok := parseServerHello(rec)
		if !ok {
			t.Fatalf("%s: not parsed: % x", c.name, rec[:16])
		}

		if got := tlsVersionName(ti.Version); got != c.wantVer {
			t.Errorf("%s: version %q, want %q", c.name, got, c.wantVer)
		}

		if ti.ALPN != c.wantALPN {
			t.Errorf("%s: ALPN %q, want %q", c.name, ti.ALPN, c.wantALPN)
		}

		if name := tlsCipherName(ti.Cipher); !strings.HasPrefix(name, "TLS_") {
			t.Errorf("%s: cipher %q (%#04x)", c.name, name, ti.Cipher)
		}

		// Bytes after the extensions (the Certificate message, in TLS 1.2)
		// are not extensions, even when they look like an ALPN one.
		trailer := []byte{0, tlsExtALPN, 0, 5, 0, 3, 2, 'x', 'y'}
		if ti, _ := parseServerHello(append(slices.Clone(rec), trailer...)); ti.ALPN != c.wantALPN {
			t.Errorf("%s: ALPN %q read past the extensions, want %q", c.name, ti.ALPN, c.wantALPN)
		}

		// Cut anywhere, it must not panic; a cut inside the fixed part fails.
		for i := range rec {
			_, _ = parseServerHello(rec[:i])
		}
	}

	if _, ok := parseServerHello(clientHello(t, "x.test")); ok {
		t.Error("a ClientHello parsed as a ServerHello")
	}
}

func TestALPNRejectsControl(t *testing.T) {
	t.Parallel()

	if got := alpnProtocol([]byte{0, 3, 2, 'h', 0x1b}); got != "" {
		t.Errorf("escape accepted: %q", got)
	}

	if got := alpnProtocol([]byte{0, 3, 2, 'h', '2'}); got != "h2" {
		t.Errorf("got %q, want h2", got)
	}
}

// A ServerHello event lands under its own flow key, and the client's rows
// (the reverse orientation) find it.
func TestLearnNameServerHello(t *testing.T) { //nolint:paralleltest // package-level tlsFlows, tlsInfoOn
	rec := serverHello(t, tls.VersionTLS12, []string{"h2"})

	server, client := netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("::ffff:10.0.0.5")
	raw := make([]byte, dnsEventMeta+len(rec))
	copy(raw[dnsEventMeta:], rec)
	binary.NativeEndian.PutUint16(raw[4:], uint16(len(rec))) //nolint:gosec // test record
	raw[6] = nameEvTLS
	copy(raw[8:], server.AsSlice())
	copy(raw[24:], client.AsSlice())
	binary.NativeEndian.PutUint16(raw[40:], 443)
	binary.NativeEndian.PutUint16(raw[42:], 51000)
	raw[44] = protoTCPNum
	learnName(raw)

	saved := tlsInfoOn
	tlsInfoOn = true

	t.Cleanup(func() { tlsInfoOn = saved })

	val := tcStatvalue{Packets: 1, Bytes: 64}

	for _, key := range []tcStatkey{
		mkTcStatkey(server, client, 443, 51000, protoTCPNum),
		mkTcStatkey(client, server, 51000, 443, protoTCPNum),
	} {
		e := addStats(nil, key, val, nil, 1.0)[0]
		if e.TLSVersion != "TLS 1.2" || e.ALPN != "h2" || e.TLSCipher == "" {
			t.Errorf("%v:%d -> %v:%d: got %q %q %q", e.SrcIP, e.SrcPort, e.DstIP, e.DstPort, e.TLSVersion, e.TLSCipher, e.ALPN)
		}
	}
}
