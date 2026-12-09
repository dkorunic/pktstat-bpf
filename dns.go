// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"errors"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"
)

// --resolve: names come from the A/AAAA answers of DNS responses and the
// SNI of TLS ClientHellos the BPF side copies out (dns_events), never from
// lookups of our own — a PTR query is slow, leaks what is being watched,
// and names a CDN edge, not the site. ECH hides the real SNI (the outer
// hello names the provider's public front instead).

const (
	dnsHeaderLen  = 12
	dnsTypeA      = 1
	dnsTypeAAAA   = 28
	dnsClassIN    = 1
	dnsMaxJumps   = 32   // compression pointers followed before giving up
	dnsLabelPtr   = 0xC0 // top label-length bits: a compression pointer
	dnsPtrLen     = 2
	dnsPtrMask    = 0x3FFF // offset bits of a compression pointer
	hostCacheMax  = 1 << 16
	dnsEventMeta  = 48   // dns_event: off u32, len u16, kind u8, pad, flowkey (40)
	nameEvDNS     = 0    // NAME_EV_DNS
	nameEvTLS     = 1    // NAME_EV_TLS
	nameEvTLSCont = 2    // NAME_EV_TLS_CONT: the next segment of a cut-short hello
	helloPartsMax = 1024 // HELLO_CONT_ENTRIES: hellos the kernel follows at once
	tlsHelloMax   = 2048 // TLS_HELLO_MAX: a first piece this long is not followed
	dnsReadBackof = 10 * time.Millisecond
)

// hostCache maps an address to the name its latest DNS answer was for.
type hostCache struct {
	m  map[netip.Addr]string
	mu sync.RWMutex
}

var hostNames = hostCache{m: make(map[netip.Addr]string)}

// namesLost counts --resolve events the kernel dropped because the perf
// buffer was full: each is a DNS answer or ClientHello whose name is missing.
var namesLost atomic.Uint64

func (c *hostCache) get(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.m[a]
}

func (c *hostCache) put(name string, addrs []netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// ponytail: wholesale reset at the cap; an LRU if churn ever makes names flicker.
	if len(c.m)+len(addrs) > hostCacheMax {
		clear(c.m)
	}

	for _, a := range addrs {
		c.m[a.Unmap()] = name
	}
}

// dnsAnswers returns a DNS message's question name and the A/AAAA addresses
// in its answer section; CNAME chains thus map to the name that was asked
// for. A message cut short (DNS_MSG_MAX) yields the records before the cut.
func dnsAnswers(msg []byte) (string, []netip.Addr) {
	if len(msg) < dnsHeaderLen {
		return "", nil
	}

	qd, an := binary.BigEndian.Uint16(msg[4:]), binary.BigEndian.Uint16(msg[6:])
	if qd == 0 || an == 0 {
		return "", nil
	}

	name, off, ok := dnsName(msg, dnsHeaderLen)
	if !ok || name == "" {
		return "", nil
	}

	for i := range qd {
		if i > 0 {
			if _, off, ok = dnsName(msg, off); !ok {
				return name, nil
			}
		}

		off += 4 // QTYPE, QCLASS
	}

	var addrs []netip.Addr

	for range an {
		if _, off, ok = dnsName(msg, off); !ok || off+10 > len(msg) {
			break
		}

		typ, class := binary.BigEndian.Uint16(msg[off:]), binary.BigEndian.Uint16(msg[off+2:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))

		off += 10
		if off+rdlen > len(msg) {
			break
		}

		if class == dnsClassIN {
			if a, ok := netip.AddrFromSlice(msg[off : off+rdlen]); ok &&
				(typ == dnsTypeA && rdlen == 4 || typ == dnsTypeAAAA && rdlen == 16) {
				addrs = append(addrs, a.Unmap())
			}
		}

		off += rdlen
	}

	return name, addrs
}

// dnsName decodes the (possibly compressed) name at off, returning it in
// lower case and the offset just past it where it began. Names are network
// input that end up on a terminal: any byte outside printable ASCII rejects
// the name, so a crafted answer cannot smuggle in escape sequences.
func dnsName(msg []byte, off int) (string, int, bool) {
	var sb strings.Builder

	end, jumps := -1, 0

	for off < len(msg) {
		l := int(msg[off])

		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}

			return strings.ToLower(sb.String()), end, true
		case l&dnsLabelPtr == dnsLabelPtr:
			if off+1 >= len(msg) || jumps >= dnsMaxJumps {
				return "", 0, false
			}

			if end < 0 {
				end = off + dnsPtrLen
			}

			jumps++
			off = int(binary.BigEndian.Uint16(msg[off:]) & dnsPtrMask)
		case l&dnsLabelPtr != 0: // reserved label types
			return "", 0, false
		default:
			if off+1+l > len(msg) {
				return "", 0, false
			}

			for _, b := range msg[off+1 : off+1+l] {
				if b <= ' ' || b > '~' {
					return "", 0, false
				}
			}

			if sb.Len() > 0 {
				sb.WriteByte('.')
			}

			sb.Write(msg[off+1 : off+1+l])
			off += 1 + l
		}
	}

	return "", 0, false
}

// dnsEvent decodes a dns_events sample: a dns_event (off, len, kind, fk)
// followed by bytes holding the message at off. fk is the flow a TLS hello
// was seen on, oriented as the packet carrying it; zero for DNS.
func dnsEvent(raw []byte) (uint8, tcFlowkey, []byte) {
	var fk tcFlowkey

	if len(raw) < dnsEventMeta {
		return 0, fk, nil
	}

	off, n := binary.NativeEndian.Uint32(raw), uint32(binary.NativeEndian.Uint16(raw[4:]))
	data := raw[dnsEventMeta:]

	if uint64(off)+uint64(n) > uint64(len(data)) {
		return 0, fk, nil
	}

	fk.Srcip.In6U.U6Addr8 = [16]byte(raw[8:24])
	fk.Dstip.In6U.U6Addr8 = [16]byte(raw[24:40])
	fk.SrcPort = binary.NativeEndian.Uint16(raw[40:])
	fk.DstPort = binary.NativeEndian.Uint16(raw[42:])
	fk.Proto = raw[44]

	return raw[6], fk, data[off : off+n]
}

// TLS ClientHello layout constants (RFC 8446 §4.1.2).
const (
	tlsRecordHdr   = 5          // type, version, length
	tlsHandshake   = 22         // record type
	tlsClientHello = 1          // handshake type
	tlsHelloFixed  = 4 + 2 + 32 // handshake hdr, legacy_version, random
	tlsExtSNI      = 0
	tlsSNIHostName = 0
	tlsLen16       = 2 // a 16-bit length field
)

// tlsSNI returns the server name a TLS ClientHello asks for, or "". The
// record may be cut short (TLS_HELLO_MAX, or the segment it arrived in);
// a name past the cut is simply not found.
func tlsSNI(rec []byte) string {
	if len(rec) < tlsRecordHdr+tlsHelloFixed || rec[0] != tlsHandshake || rec[tlsRecordHdr] != tlsClientHello {
		return ""
	}

	b := rec[tlsRecordHdr+tlsHelloFixed:]

	// skip reads an n-byte big-endian length and skips that many bytes.
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}

		v := 0
		for _, c := range b[:n] {
			v = v<<bitsPerByte | int(c)
		}

		if len(b) < n+v {
			return false
		}

		b = b[n+v:]

		return true
	}

	// session id, cipher suites, compression methods
	if !skip(1) || !skip(tlsLen16) || !skip(1) || len(b) < tlsLen16 {
		return ""
	}

	b = b[tlsLen16:] // extensions length: trust the per-extension bounds instead

	for len(b) >= 4 {
		typ, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return ""
		}

		if typ == tlsExtSNI {
			return sniHostName(b[4 : 4+l])
		}

		b = b[4+l:]
	}

	return ""
}

// sniHostName picks the host_name entry of a server_name extension body.
// Like DNS names it is network input bound for a terminal: anything outside
// printable ASCII, or a space, rejects it.
func sniHostName(ext []byte) string {
	if len(ext) < tlsLen16 {
		return ""
	}

	list := ext[tlsLen16:]
	for len(list) >= 3 {
		typ, l := list[0], int(binary.BigEndian.Uint16(list[1:]))
		if len(list) < 3+l {
			return ""
		}

		if typ == tlsSNIHostName {
			name := list[3 : 3+l]
			if len(name) == 0 {
				return ""
			}

			for _, c := range name {
				if c <= ' ' || c > '~' {
					return ""
				}
			}

			return strings.ToLower(string(name))
		}

		list = list[3+l:]
	}

	return ""
}

// learnName feeds one dns_events sample into hostNames, or for a
// ServerHello into tlsFlows. The BPF side only sends what was asked for
// (resolve_enabled, tls_enabled).
func learnName(raw []byte) {
	kind, fk, msg := dnsEvent(raw)

	switch kind {
	case nameEvDNS:
		if name, addrs := dnsAnswers(msg); name != "" && len(addrs) > 0 {
			hostNames.put(name, addrs)
		}
	case nameEvTLS:
		if len(msg) > tlsRecordHdr && msg[tlsRecordHdr] == tlsServerHello {
			if ti, ok := parseServerHello(msg); ok {
				tlsFlows.put(fk, ti)
			}

			return
		}

		if !learnSNI(fk, msg) {
			helloParts.start(fk, msg)
		}
	case nameEvTLSCont:
		// A piece of tlsHelloMax was capped, and the kernel stops following
		// there (hello_cont_emit): nothing more will come for this hello.
		if hello, ok := helloParts.add(fk, msg); ok &&
			(learnSNI(fk, hello) || len(hello) >= tlsRecordLen(hello) || len(msg) >= tlsHelloMax) {
			helloParts.drop(fk)
		}
	}
}

// learnSNI names the server a ClientHello was sent to (fk.dstip) after its
// SNI, reporting whether the hello had one in reach.
func learnSNI(fk tcFlowkey, hello []byte) bool {
	name := tlsSNI(hello)
	if name == "" {
		return false
	}

	if addr := bytesToAddr(fk.Dstip.In6U.U6Addr8); addr.IsValid() && !addr.IsUnspecified() {
		hostNames.put(name, []netip.Addr{addr})
	}

	return true
}

// tlsRecordLen is the full length of the TLS record rec starts, 0 when rec
// is too short to say.
func tlsRecordLen(rec []byte) int {
	if len(rec) < tlsRecordHdr {
		return 0
	}

	return tlsRecordHdr + int(binary.BigEndian.Uint16(rec[3:]))
}

// helloBuf holds ClientHellos cut short at a segment boundary, by flow,
// until the kernel sends the rest (NAME_EV_TLS_CONT, see hello_cont in
// bpf/counter_common.h): with a post-quantum key share and shuffled
// extensions the SNI is often past the first segment.
type helloBuf struct {
	m  map[tcFlowkey][]byte
	mu sync.Mutex
}

var helloParts = helloBuf{m: make(map[tcFlowkey][]byte)}

// helloFollowed is whether the kernel sends the rest of a cut-short
// ClientHello: packet modes only, KProbes has no hello_cont (set in run).
var helloFollowed = true

// start keeps the first piece of a hello whose record runs past it, when
// the kernel will follow it (hello_cont_note's conditions): anything else
// would sit here until the reset at helloPartsMax, taking live ones with it.
func (h *helloBuf) start(fk tcFlowkey, part []byte) {
	if !helloFollowed || len(part) >= tlsHelloMax || len(part) <= tlsRecordHdr || part[tlsRecordHdr] != tlsClientHello || tlsRecordLen(part) <= len(part) {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	// ponytail: wholesale reset at the cap; the kernel follows no more at once.
	if len(h.m) >= helloPartsMax {
		clear(h.m)
	}

	h.m[fk] = slices.Clone(part)
}

// add appends the next piece to fk's hello, returning the hello so far;
// false when none is being held (its first piece was lost).
func (h *helloBuf) add(fk tcFlowkey, part []byte) ([]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	b, ok := h.m[fk]
	if !ok {
		return nil, false
	}

	b = append(b, part...)
	h.m[fk] = b

	return b, true
}

func (h *helloBuf) drop(fk tcFlowkey) {
	h.mu.Lock()
	defer h.mu.Unlock()

	delete(h.m, fk)
}

// startResolver feeds the DNS answers on m into hostNames until the
// returned stop func is called; without --resolve, or a mode with no DNS
// answers to read (m nil), it does nothing. Failing to start only loses
// the names.
func startResolver(m *ebpf.Map) func() {
	if (!resolving && !tlsInfoOn) || m == nil {
		return func() {}
	}

	rd, err := perf.NewReader(m, PerfBufferPages*os.Getpagesize())
	if err != nil {
		log.Printf("Warning: --resolve/--tls disabled, opening the event buffer failed: %v", err)

		return func() {}
	}

	go func() {
		for {
			r, err := rd.Read()
			if err != nil {
				if errors.Is(err, perf.ErrClosed) {
					return
				}

				time.Sleep(dnsReadBackof)

				continue
			}

			namesLost.Add(r.LostSamples)
			learnName(r.RawSample)
		}
	}()

	return func() {
		_ = rd.Close()

		if n := namesLost.Load(); n > 0 {
			log.Printf("Warning: lost %d DNS/TLS events to a full perf buffer; some hosts are unnamed or TLS flows undecoded", n)
		}
	}
}

// formatNamesLost renders the lost-event counter for --metrics, under
// --resolve only.
func formatNamesLost() string {
	if !resolving && !tlsInfoOn {
		return ""
	}

	var sb strings.Builder

	writeHeader(&sb, "pktstat_resolve_events_lost_total", "counter",
		"DNS answers and TLS hellos --resolve/--tls lost to a full perf buffer.")
	writeSample(&sb, "pktstat_resolve_events_lost_total", "", "", namesLost.Load())

	return sb.String()
}
