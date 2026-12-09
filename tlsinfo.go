// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/tls"
	"encoding/binary"
	"sync"
)

// --tls: what each TLS flow negotiated, read from the ServerHello the BPF
// side copies out once per flow (dns_events, kind NAME_EV_TLS): the
// protocol version, the cipher suite and, up to TLS 1.2, the ALPN
// protocol. TLS 1.3 encrypts everything after the ServerHello, ALPN's
// answer (EncryptedExtensions) included.

const (
	tlsServerHello    = 2  // handshake type
	tlsExtALPN        = 16 // application_layer_protocol_negotiation
	tlsExtSupportedVs = 43 // supported_versions: the real version in 1.3
	tlsCacheMax       = 1 << 16
)

type tlsInfo struct {
	ALPN    string
	Version uint16
	Cipher  uint16
}

type tlsCache struct {
	m  map[tcFlowkey]tlsInfo
	mu sync.RWMutex
}

var tlsFlows = tlsCache{m: make(map[tcFlowkey]tlsInfo)}

func (c *tlsCache) put(k tcFlowkey, ti tlsInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// ponytail: wholesale reset at the cap, as hostNames does.
	if len(c.m) >= tlsCacheMax {
		clear(c.m)
	}

	c.m[k] = ti
}

// lookup finds a flow's entry under either orientation: the ServerHello
// travels server → client, so the client's rows hit the reverse key.
func (c *tlsCache) lookup(fk, rev tcFlowkey) (tlsInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return lookupEither(c.m, fk, rev)
}

// parseServerHello reads a TLS record holding a ServerHello. TLS 1.3 keeps
// legacy_version at 1.2 and puts the real one in supported_versions.
func parseServerHello(rec []byte) (tlsInfo, bool) {
	var ti tlsInfo

	if len(rec) < tlsRecordHdr+tlsHelloFixed || rec[0] != tlsHandshake || rec[tlsRecordHdr] != tlsServerHello {
		return ti, false
	}

	ti.Version = binary.BigEndian.Uint16(rec[tlsRecordHdr+4:])
	b := rec[tlsRecordHdr+tlsHelloFixed:]

	// session id, then cipher suite and compression method
	if len(b) < 1 || len(b) < 1+int(b[0])+3 {
		return ti, false
	}

	b = b[1+int(b[0]):]
	ti.Cipher = binary.BigEndian.Uint16(b)
	b = b[3:]

	if len(b) < tlsLen16 {
		return ti, true // no extensions (TLS 1.2 and older may omit them)
	}

	// Bound the walk by the declared length: in TLS 1.2 the Certificate
	// message usually follows in the same record.
	if n := int(binary.BigEndian.Uint16(b)) + tlsLen16; n < len(b) {
		b = b[:n]
	}

	b = b[tlsLen16:]

	for len(b) >= 4 {
		typ, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			break
		}

		ext := b[4 : 4+l]

		switch typ {
		case tlsExtSupportedVs:
			if len(ext) == tlsLen16 {
				ti.Version = binary.BigEndian.Uint16(ext)
			}
		case tlsExtALPN:
			ti.ALPN = alpnProtocol(ext)
		}

		b = b[4+l:]
	}

	return ti, true
}

// alpnProtocol is the one protocol a server's ALPN extension selects;
// like SNI it is network input bound for a terminal, so anything outside
// printable ASCII rejects it.
func alpnProtocol(ext []byte) string {
	if len(ext) < tlsLen16+1 {
		return ""
	}

	l := int(ext[tlsLen16])
	if l == 0 || len(ext) < tlsLen16+1+l {
		return ""
	}

	p := ext[tlsLen16+1 : tlsLen16+1+l]
	for _, c := range p {
		if c <= ' ' || c > '~' {
			return ""
		}
	}

	return string(p)
}

// tlsVersionName and tlsCipherName lean on crypto/tls's own tables; an
// unknown value prints as hex.
func tlsVersionName(v uint16) string {
	if v == 0 {
		return ""
	}

	return tls.VersionName(v)
}

func tlsCipherName(c uint16) string {
	if c == 0 {
		return ""
	}

	return tls.CipherSuiteName(c)
}
