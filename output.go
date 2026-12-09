// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
)

const (
	Bps  float64 = 1.0
	Kbps         = 1000 * Bps
	Mbps         = 1000 * Kbps
	Gbps         = 1000 * Mbps
	Tbps         = 1000 * Gbps
)

// Protocol names for outputPlain/MarshalJSON switch arms; match helpers.go protoNames.
const (
	protoTCP    = "TCP"
	protoUDP    = "UDP"
	protoICMPv4 = "ICMPv4"
	protoICMPv6 = "IPv6-ICMP"
	protoESP    = "IPSEC-ESP"
	protoAH     = "IPSEC-AH"
	protoGRE    = "GRE"
	protoOSPF   = "OSPFIGP"
	protoIGMP   = "IGMP"
	protoSCTP   = "SCTP"
	protoARP    = "ARP"
	protoL2     = "L2"
	protoRetx   = "TCP-RETX"
)

// processMap processes a given ebpf.Map object by iterating over all its entries,
// converting the counter values into a statEntry slice, and sorting the slice
// using the given sortFunc.
//
// Parameters:
//   - m *ebpf.Map: the eBPF map to process
//   - start time.Time: the start time for calculating entry duration
//   - sortFunc func([]statEntry): a function to sort the statEntry slice
//
// Returns:
//   - []statEntry: the sorted statEntry slice
//   - error: an error if any occurred during map iteration, otherwise nil
func processMap(m *ebpf.Map, l7 *ebpf.Map, start time.Time, sortFunc func([]statEntry), buf []statEntry) ([]statEntry, error) {
	stats, err := listMap(m, l7, start, buf)
	sortFunc(stats)

	return stats, err
}

// sortDescBy sorts a slice of statEntry in descending order of the value
// returned by key. NaN keys would violate strict weak ordering — callers must
// guarantee non-NaN (true for Bitrate by construction, trivial for integers).
func sortDescBy[K cmp.Ordered](stats []statEntry, key func(statEntry) K) {
	slices.SortFunc(stats, func(a, b statEntry) int {
		ka, kb := key(a), key(b)
		if ka > kb {
			return -1
		}
		if ka < kb {
			return 1
		}

		return 0
	})
}

// bitrateSort sorts a slice of statEntry objects by Bitrate (descending).
// Bitrate is non-NaN by construction: bytes ≥ 0, dur ≥ 1e-9.
func bitrateSort(stats []statEntry) {
	sortDescBy(stats, func(e statEntry) float64 { return e.Bitrate })
}

// packetSort sorts a slice of statEntry objects by Packets (descending).
func packetSort(stats []statEntry) {
	sortDescBy(stats, func(e statEntry) uint64 { return e.Packets })
}

// bytesSort sorts a slice of statEntry objects by Bytes (descending).
func bytesSort(stats []statEntry) {
	sortDescBy(stats, func(e statEntry) uint64 { return e.Bytes })
}

// srcIPSort sorts a slice of statEntry objects by their SrcIP field in ascending order.
//
// Parameters:
//
//	stats []statEntry - the slice of statEntry objects to be sorted
func srcIPSort(stats []statEntry) {
	slices.SortFunc(stats, func(a, b statEntry) int {
		return a.SrcIP.Compare(b.SrcIP)
	})
}

// dstIPSort sorts a slice of statEntry objects by their DstIP field in ascending order.
//
// Parameters:
//
//	stats []statEntry - the slice of statEntry objects to be sorted
func dstIPSort(stats []statEntry) {
	slices.SortFunc(stats, func(a, b statEntry) int {
		return a.DstIP.Compare(b.DstIP)
	})
}

// appendHex16 appends n to buf as a 4-digit, zero-padded lowercase hex string.
// Replaces fmt.Sprintf("%04x", n) and the hand-rolled zero-pad loop in the
// hot rendering paths; allocation-free when callers reuse buf.
func appendHex16(buf []byte, n uint16) []byte {
	const hex = "0123456789abcdef"
	return append(buf,
		hex[(n>>12)&0xF],
		hex[(n>>8)&0xF],
		hex[(n>>4)&0xF],
		hex[n&0xF],
	)
}

// formatBitrate formats the bitrate value into a human-readable string.
//
// It takes a float64 parameter representing the bitrate and returns a string.
func formatBitrate(b float64) string {
	switch {
	case b < Kbps:
		return strconv.FormatFloat(b, 'f', 2, 64) + " bps"
	case b < Mbps:
		return strconv.FormatFloat(b/Kbps, 'f', 2, 64) + " Kbps"
	case b < Gbps:
		return strconv.FormatFloat(b/Mbps, 'f', 2, 64) + " Mbps"
	case b < Tbps:
		return strconv.FormatFloat(b/Gbps, 'f', 2, 64) + " Gbps"
	}

	return strconv.FormatFloat(b/Tbps, 'f', 2, 64) + " Tbps"
}

// outputPlain formats the provided statEntry slice into a plain text string.
// showProcessInfo controls whether the per-row pid/comm/cgroup suffix is
// emitted (true under --kprobes / --cgroup). Caller knows the mode; passing
// it in keeps outputPlain decoupled from the global flag pointers and makes
// the function trivially testable without a flag-init shim.
func outputPlain(m []statEntry, showProcessInfo bool) string {
	var sb strings.Builder

	perEntry := 128
	if showProcessInfo {
		perEntry = 256
	}

	sb.Grow(len(m) * perEntry)

	// Reused via AppendTo / AppendUint to avoid per-row string allocs.
	var addrBuf []byte

	for _, v := range m {
		sb.WriteString("bitrate: ")
		sb.WriteString(formatBitrate(v.Bitrate))
		sb.WriteString(", packets: ")
		sb.WriteString(strconv.FormatUint(v.Packets, 10))
		sb.WriteString(", bytes: ")
		sb.WriteString(strconv.FormatUint(v.Bytes, 10))
		sb.WriteString(", proto: ")
		sb.WriteString(v.Proto)

		if v.AppProto != "" {
			sb.WriteString(", l7: ")
			sb.WriteString(v.AppProto)
		}

		if v.Dir != "" {
			sb.WriteString(", dir: ")
			sb.WriteString(v.Dir)
		}

		if v.Reason != "" {
			sb.WriteString(", reason: ")
			sb.WriteString(v.Reason)
		}

		if v.TCPFlags != 0 {
			sb.WriteString(", flags: ")
			sb.WriteString(tcpFlagsString(v.TCPFlags))
		}

		if v.SRTTUs != 0 {
			sb.WriteString(", srtt: ")
			sb.WriteString((time.Duration(v.SRTTUs) * time.Microsecond).String())
		}

		if v.TTLMin != 0 {
			sb.WriteString(", ttl: ")
			sb.WriteString(strconv.Itoa(int(v.TTLMin)))

			if v.TTLMax != v.TTLMin {
				sb.WriteByte('-')
				sb.WriteString(strconv.Itoa(int(v.TTLMax)))
			}
		}

		if v.DSCP != 0 {
			sb.WriteString(", dscp: ")
			sb.WriteString(strconv.Itoa(int(v.DSCP)))
		}

		if v.ECN != "" {
			sb.WriteString(", ecn: ")
			sb.WriteString(v.ECN)
		}

		if v.TLSVersion != "" {
			sb.WriteString(", tls: ")
			sb.WriteString(v.TLSVersion)
			sb.WriteByte(' ')
			sb.WriteString(v.TLSCipher)

			if v.ALPN != "" {
				sb.WriteByte(' ')
				sb.WriteString(v.ALPN)
			}
		}

		if v.InnerSrcIP.IsValid() {
			sb.WriteString(", inner: ")

			if hasL4Ports(v.InnerProto) {
				sb.WriteString(netip.AddrPortFrom(v.InnerSrcIP, v.InnerSrcPort).String())
				sb.WriteString(" -> ")
				sb.WriteString(netip.AddrPortFrom(v.InnerDstIP, v.InnerDstPort).String())
			} else { // ICMP type/code and the like are not ports
				sb.WriteString(v.InnerSrcIP.String())
				sb.WriteString(" -> ")
				sb.WriteString(v.InnerDstIP.String())
			}

			sb.WriteByte(' ')
			sb.WriteString(v.InnerProto)
			sb.WriteString(", vni: ")
			sb.WriteString(strconv.FormatUint(uint64(v.VNI), 10))
		}

		if v.ConnectUs != 0 {
			sb.WriteString(", connect: ")
			sb.WriteString((time.Duration(v.ConnectUs) * time.Microsecond).String())
		}

		if v.DNSResponses != 0 {
			sb.WriteString(", dns: ")
			sb.WriteString(v.DNSRcode)
			sb.WriteString(", dnsErrors: ")
			sb.WriteString(strconv.FormatUint(uint64(v.DNSErrors), 10))
			sb.WriteByte('/')
			sb.WriteString(strconv.FormatUint(uint64(v.DNSResponses), 10))

			if v.DNSLatencyUs != 0 {
				sb.WriteString(", dnsLatency: ")
				sb.WriteString((time.Duration(v.DNSLatencyUs) * time.Microsecond).String()) //nolint:gosec // µs fits
			}
		}

		addrBuf = writeEndpoints(&sb, &v, addrBuf)

		if v.SrcHost != "" {
			sb.WriteString(", srcHost: ")
			sb.WriteString(v.SrcHost)
		}

		if v.DstHost != "" {
			sb.WriteString(", dstHost: ")
			sb.WriteString(v.DstHost)
		}

		if v.SrcNetName != "" {
			sb.WriteString(", srcNet: ")
			sb.WriteString(v.SrcNetName)
		}

		if v.DstNetName != "" {
			sb.WriteString(", dstNet: ")
			sb.WriteString(v.DstNetName)
		}

		if v.CommunityID != "" {
			sb.WriteString(", communityId: ")
			sb.WriteString(v.CommunityID)
		}

		if v.ConnFail != "" {
			sb.WriteString(", connFail: ")
			sb.WriteString(v.ConnFail)
		}

		if v.NatSrcIP.IsValid() {
			sb.WriteString(", nat: ")
			addrBuf = netip.AddrPortFrom(v.NatSrcIP, v.NatSrcPort).AppendTo(addrBuf[:0])
			addrBuf = append(addrBuf, " -> "...)
			addrBuf = netip.AddrPortFrom(v.NatDstIP, v.NatDstPort).AppendTo(addrBuf)
			sb.Write(addrBuf)
		}

		if showProcessInfo {
			if v.Pid > 0 {
				sb.WriteString(", pid: ")
				sb.WriteString(strconv.FormatInt(int64(v.Pid), 10))
			}

			if v.Comm != "" {
				sb.WriteString(", comm: ")
				sb.WriteString(v.Comm)
			}
		}

		// Also TC egress rows, which carry the sending socket's cgroup.
		if v.CGroup != "" {
			sb.WriteString(", cgroup: ")
			sb.WriteString(v.CGroup)
		}

		writeWhere(&sb, v)
		sb.WriteByte('\n')
	}

	return sb.String()
}

// writeEndpoints appends a row's endpoints and, for protocols that pack
// metadata into the port slots, that metadata decoded. addrBuf is scratch,
// returned for reuse.
func writeEndpoints(sb *strings.Builder, v *statEntry, addrBuf []byte) []byte {
	// Address-only endpoints, for protocols without ports.
	addrs := func() {
		sb.WriteString(", src: ")
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		sb.Write(addrBuf)
		sb.WriteString(", dst: ")
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		sb.Write(addrBuf)
	}

	// typeVer appends ", type: NAME" and, when known, ", vN".
	typeVer := func(name string) {
		sb.WriteString(", type: ")
		sb.WriteString(name)

		if v.DstPort != 0 {
			sb.WriteString(", v")
			sb.WriteString(strconv.FormatUint(uint64(v.DstPort), 10))
		}
	}

	switch v.Proto {
	case protoICMPv4, protoICMPv6:
		addrs()
		sb.WriteString(", type: ")
		sb.WriteString(strconv.FormatUint(uint64(v.SrcPort), 10))
		sb.WriteString(", code: ")
		sb.WriteString(strconv.FormatUint(uint64(v.DstPort), 10))
	case protoESP, protoAH:
		addrs()
		sb.WriteString(", spi: 0x")
		sb.WriteString(strconv.FormatUint(uint64(uint32(v.SrcPort)<<16|uint32(v.DstPort)), 16))
	case protoGRE:
		addrs()
		sb.WriteString(", inner: ")
		sb.WriteString(etherTypeName(v.SrcPort))
		sb.WriteString(", flags: 0x")

		addrBuf = appendHex16(addrBuf[:0], v.DstPort)
		sb.Write(addrBuf)
	case protoOSPF:
		addrs()
		typeVer(ospfTypeName(v.SrcPort))
	case protoIGMP:
		addrs()
		typeVer(igmpTypeName(v.SrcPort))
	case protoARP:
		addrs()
		sb.WriteString(", op: ")
		sb.WriteString(arpOpName(v.SrcPort))
	case protoL2:
		if v.SrcMAC != "" {
			sb.WriteString(", src: ")
			sb.WriteString(v.SrcMAC)
			sb.WriteString(", dst: ")
			sb.WriteString(v.DstMAC)
		}

		sb.WriteString(", type: ")
		sb.WriteString(l2TypeName(v.SrcPort, v.DstPort))
	default:
		// addr:port without IPv6 brackets, as this output always had.
		sb.WriteString(", src: ")
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		addrBuf = append(addrBuf, ':')
		addrBuf = strconv.AppendUint(addrBuf, uint64(v.SrcPort), 10)
		sb.Write(addrBuf)
		sb.WriteString(", dst: ")
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		addrBuf = append(addrBuf, ':')
		addrBuf = strconv.AppendUint(addrBuf, uint64(v.DstPort), 10)
		sb.Write(addrBuf)
	}

	return addrBuf
}

// writeWhere appends where a row was counted, when that is not implied:
// the interface when --iface named several, a namespace other than ours.
func writeWhere(sb *strings.Builder, v statEntry) {
	if v.Iface != "" && len(ifaceNames) > 1 {
		sb.WriteString(", iface: ")
		sb.WriteString(v.Iface)
	}

	if v.Netns != 0 && v.Netns != selfNetns {
		sb.WriteString(", netns: ")
		sb.WriteString(netnsLabel(v))
	}
}

// outputJSON encodes m as a JSON array to os.Stdout. The encoder is built
// per call so that we resolve os.Stdout at call time (a package-level encoder
// would freeze the original fd at init, which would silently mis-write if
// anything ever swaps os.Stdout); the allocation is negligible because
// outputJSON is invoked once per CLI run.
//
// Generic over the row type so per-flow and aggregate output share one path;
// []statEntry elements stay addressable, so the *statEntry MarshalJSON
// override below is still selected.
func outputJSON[T any](m []T) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(m); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error encoding JSON output: %v\n", err)
	}
}

// MarshalJSON augments the default struct-tag encoding with protocol-aware
// fields for the protocols where src_port/dst_port carry packed metadata
// (ESP/AH SPI, ARP opcode, OSPF and IGMP type/version, GRE inner protocol/flags).
//
// Existing fields (srcPort, dstPort, proto, srcIp, dstIp, etc.) are always
// emitted, so consumers that ignore the new fields keep their current shape.
func (e *statEntry) MarshalJSON() ([]byte, error) {
	type alias statEntry

	type extended struct {
		*alias

		SPI      *uint32 `json:"spi,omitempty"`
		IdleSec  *uint32 `json:"idleSec,omitempty"`
		GREFlags *uint16 `json:"greFlags,omitempty"`
		ARPOp    string  `json:"arpOp,omitempty"`
		L2Type   string  `json:"l2Type,omitempty"`
		OSPFType string  `json:"ospfType,omitempty"`
		IGMPType string  `json:"igmpType,omitempty"`
		GREInner string  `json:"greInner,omitempty"`
		TCPFlags string  `json:"tcpFlags,omitempty"`
		OSPFVer  uint8   `json:"ospfVersion,omitempty"`
		IGMPVer  uint8   `json:"igmpVersion,omitempty"`
	}

	ext := extended{alias: (*alias)(e), TCPFlags: tcpFlagsString(e.TCPFlags)}

	if !e.LastSeen.IsZero() {
		ext.IdleSec = &e.IdleSec
	}

	switch e.Proto {
	case protoESP, protoAH:
		spi := uint32(e.SrcPort)<<16 | uint32(e.DstPort) //nolint:mnd
		ext.SPI = &spi
	case protoARP:
		ext.ARPOp = arpOpName(e.SrcPort)
	case protoL2:
		ext.L2Type = l2TypeName(e.SrcPort, e.DstPort)
	case protoOSPF:
		ext.OSPFType = ospfTypeName(e.SrcPort)
		ext.OSPFVer = uint8(e.DstPort) //nolint:gosec // OSPF version is 2 or 3
	case protoIGMP:
		ext.IGMPType = igmpTypeName(e.SrcPort)
		ext.IGMPVer = uint8(e.DstPort) //nolint:gosec // IGMP version is 1-3
	case protoGRE:
		ext.GREInner = etherTypeName(e.SrcPort)
		flags := e.DstPort
		ext.GREFlags = &flags
	}

	return json.Marshal(&ext)
}

// bsliceToString converts a slice of int8 values to a string by first
// transforming each int8 element to a byte. It then trims any NULL
// characters from the resulting byte slice before converting it to
// a string.
//
// Parameters:
//   - bs []int8: The slice of int8 values to be converted.
//
// Returns:
//   - string: The resulting string after conversion and trimming.
func bsliceToString(bs []int8) string {
	// Reinterpret []int8 → []byte without alloc; same layout.
	b := unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(bs))), len(bs))

	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}

	return string(b)
}

// aggUnknown labels rows whose grouping field is empty (e.g. --aggregate-by
// cgroup in TC/XDP mode, where no cgroup is attributed). Without it those rows
// would collapse under "" and vanish from JSON via the omitempty tag, making
// an unattributed group indistinguishable from the grand total.
const aggUnknown = "unknown"

// aggPerEntryHint is a rough per-row byte budget for the plain aggregate
// renderer; rows are far shorter than per-flow ones (no addresses or ports).
const aggPerEntryHint = 96

var (
	errEmptyBitrate     = errors.New("value is empty")
	errNonFiniteBitrate = errors.New("value must be a finite, non-negative number")
)

// bitrateUnits maps a lowercased suffix to its multiplier. Order matters: the
// table is scanned top-down and "kbps" must be tried before "bps", which it
// ends with. Units are decimal (1000-based), matching formatBitrate.
var bitrateUnits = []struct {
	suffix string
	mult   float64
}{
	{"tbps", Tbps},
	{"gbps", Gbps},
	{"mbps", Mbps},
	{"kbps", Kbps},
	{"bps", Bps},
	{"t", Tbps},
	{"g", Gbps},
	{"m", Mbps},
	{"k", Kbps},
}

// parseBitrate parses a bitrate threshold such as "100Mbps", "1.5 Gbps",
// "2G" or a bare "1000" (bits per second, the unit when no suffix is given).
//
// It is deliberately the inverse of formatBitrate — same decimal units, same
// suffixes, whitespace and case tolerated — so a figure printed by pktstat-bpf
// can be pasted straight back in as a threshold.
func parseBitrate(s string) (float64, error) {
	num := strings.ToLower(strings.TrimSpace(s))
	if num == "" {
		return 0, errEmptyBitrate
	}

	mult := Bps

	for _, u := range bitrateUnits {
		if rest, ok := strings.CutSuffix(num, u.suffix); ok {
			mult = u.mult
			num = strings.TrimSpace(rest)

			break
		}
	}

	v, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0, fmt.Errorf("not a number: %w", err)
	}

	// Guard the threshold comparison: NaN would make every comparison false
	// and silently disable the check, and Inf/negative are nonsense as limits.
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, errNonFiniteBitrate
	}

	return v * mult, nil
}

var errBitrateAsPPS = errors.New("a packet rate takes a count such as 50k, not a bitrate")

// parsePacketRate parses a packets-per-second threshold such as "50000",
// "50k", "1.5M" or "50kpps". It shares parseBitrate's decimal suffixes, but a
// bitrate unit is rejected outright: "100Mbps" pasted into --exit-over-pps
// would otherwise be read as 100 Mpps and silently never fire.
func parsePacketRate(s string) (float64, error) {
	num := strings.ToLower(strings.TrimSpace(s))
	if strings.HasSuffix(num, "bps") {
		return 0, errBitrateAsPPS
	}

	return parseBitrate(strings.TrimSuffix(num, "pps"))
}

// aggBitrate and aggPPS select the rate an --exit-over* threshold applies to.
func aggBitrate(e aggEntry) float64 { return e.Bitrate }
func aggPPS(e aggEntry) float64     { return e.Pps }

// exceedsRate reports whether any aggregate row's rate is strictly above limit.
//
// "Any row" is what makes this useful with --aggregate-by: the check fires
// when a single cgroup or process crosses the line, rather than only when the
// combined traffic does. With a plain --aggregate there is one row anyway.
func exceedsRate(agg []aggEntry, limit float64, rate func(aggEntry) float64) bool {
	for i := range agg {
		if rate(agg[i]) > limit {
			return true
		}
	}

	return false
}

// hasL4Ports reports whether SrcPort/DstPort hold real ports for this row.
// ICMP, ESP/AH, GRE, OSPF and ARP pack unrelated metadata into those fields,
// so port filters and port grouping must ignore them.
func hasL4Ports(proto string) bool {
	return proto == protoTCP || proto == protoUDP || proto == protoSCTP || proto == protoRetx
}

// portKey renders a port with its protocol ("443/TCP"), since the same number
// over TCP and UDP is usually a different service. Empty when there is no port.
func portKey(proto string, port uint16) string {
	if !hasL4Ports(proto) {
		return ""
	}

	return strconv.FormatUint(uint64(port), 10) + "/" + l4Name(proto)
}

// l4Name folds TCP-RETX into TCP: a retransmit belongs to the same port and
// service as the rest of its connection.
func l4Name(proto string) string {
	if proto == protoRetx {
		return protoTCP
	}

	return proto
}

// Prefix lengths for the srcnet/dstnet grouping: the conventional smallest
// routed allocation for each family, which is what a DoS source usually is.
const (
	netKeyBits4 = 24
	netKeyBits6 = 64
)

// netKey maps an address to its enclosing /24 (IPv4) or /64 (IPv6).
// endpoint is a row's address for grouping: the IP, or the MAC of an L2 row
// ("" — grouped under aggUnknown — when it has neither).
func endpoint(a netip.Addr, mac string) string {
	if a.IsValid() {
		return a.String()
	}

	return mac
}

func netKey(a netip.Addr) string {
	if !a.IsValid() {
		return "" // grouped under aggUnknown
	}

	bits := netKeyBits6
	if a.Is4() {
		bits = netKeyBits4
	}

	p, _ := a.Prefix(bits) // cannot fail: valid address, bits within its length

	return p.String()
}

// aggKeyFuncs maps an --aggregate-by name to its grouping accessor. Keeping
// the table and the flag help text derived from the same source means a new
// key never needs a matching edit in flags.go.
var aggKeyFuncs = map[string]func(statEntry) string{
	"cgroup":    func(e statEntry) string { return e.CGroup },
	"comm":      func(e statEntry) string { return e.Comm },
	"proto":     func(e statEntry) string { return e.Proto },
	"srcip":     func(e statEntry) string { return endpoint(e.SrcIP, e.SrcMAC) },
	"dstip":     func(e statEntry) string { return endpoint(e.DstIP, e.DstMAC) },
	"pid":       func(e statEntry) string { return strconv.FormatInt(int64(e.Pid), 10) },
	"l7":        func(e statEntry) string { return e.AppProto },
	"srcport":   func(e statEntry) string { return portKey(e.Proto, e.SrcPort) },
	"dstport":   func(e statEntry) string { return portKey(e.Proto, e.DstPort) },
	"srcnet":    func(e statEntry) string { return netKey(e.SrcIP) },
	"dstnet":    func(e statEntry) string { return netKey(e.DstIP) },
	"srchost":   func(e statEntry) string { return cmp.Or(e.SrcHost, endpoint(e.SrcIP, e.SrcMAC)) },
	"dsthost":   func(e statEntry) string { return cmp.Or(e.DstHost, endpoint(e.DstIP, e.DstMAC)) },
	"connfail":  func(e statEntry) string { return e.ConnFail },
	"pair":      func(e statEntry) string { return endpoint(e.SrcIP, e.SrcMAC) + " -> " + endpoint(e.DstIP, e.DstMAC) },
	"dir":       func(e statEntry) string { return e.Dir },
	"pod":       func(e statEntry) string { return podFromCgroup(e.CGroup) },
	netnsKey:    netnsLabel,
	"reason":    func(e statEntry) string { return e.Reason },
	"container": func(e statEntry) string { return containerFromCgroup(e.CGroup) },
	"tcpflags":  func(e statEntry) string { return tcpFlagsString(e.TCPFlags) },
	"dnsrcode":  func(e statEntry) string { return e.DNSRcode },
	"service":   serviceKey,
	"iface":     func(e statEntry) string { return e.Iface },

	"srcnetname":  func(e statEntry) string { return e.SrcNetName },
	"dstnetname":  func(e statEntry) string { return e.DstNetName },
	"netnamepair": netNamePair,
}

// serviceKey is the server end of a row ("addr:port/proto") by its Role;
// rows of unknown role group under aggUnknown.
func serviceKey(e statEntry) string {
	switch e.Role {
	case roleServer:
		return netip.AddrPortFrom(e.SrcIP, e.SrcPort).String() + "/" + l4Name(e.Proto)
	case roleClient:
		return netip.AddrPortFrom(e.DstIP, e.DstPort).String() + "/" + l4Name(e.Proto)
	}

	return ""
}

// Kubernetes and container runtimes encode identity in the cgroup path, for
// example (systemd and cgroupfs drivers, then plain Docker):
//
//	/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1b2c..._4e5f.slice/cri-containerd-<64 hex>.scope
//	/kubepods/besteffort/pod1b2c...-4e5f/<64 hex>
//	/system.slice/docker-<64 hex>.scope
//
// The pod UID and container ID are all that is locally knowable; names need
// the API server, so these keys print IDs that kubectl/crictl output matches.
var (
	podUIDRe      = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)
	containerIDRe = regexp.MustCompile(`(?:^|[/-])([0-9a-f]{64})(?:\.scope)?$`)
)

// containerIDLen is the short ID length docker ps and crictl ps display.
const containerIDLen = 12

// podFromCgroup extracts the pod UID ("" when the path is not a pod's), with
// the systemd driver's underscores restored to the canonical dashes.
func podFromCgroup(path string) string {
	m := podUIDRe.FindStringSubmatch(path)
	if m == nil {
		return ""
	}

	return strings.ReplaceAll(m[1], "_", "-")
}

// containerFromCgroup extracts the short container ID ("" for non-container cgroups).
func containerFromCgroup(path string) string {
	m := containerIDRe.FindStringSubmatch(path)
	if m == nil {
		return ""
	}

	return m[1][:containerIDLen]
}

// aggregateKeys returns the valid --aggregate-by names in stable order, for
// help text and error messages.
func aggregateKeys() []string {
	keys := make([]string, 0, len(aggKeyFuncs))
	for k := range aggKeyFuncs {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	return keys
}

// aggKeyFunc resolves an --aggregate-by name to its grouping function. The
// bool reports whether the name was recognised.
func aggKeyFunc(name string) (func(statEntry) string, bool) {
	fn, ok := aggKeyFuncs[name]

	return fn, ok
}

// aggregateStats collapses per-flow rows into aggregate rows. A nil keyOf
// produces exactly one grand-total row, including for empty input — a
// threshold script wants {"bytes":0} rather than an empty array when the
// capture window saw no traffic. A non-nil keyOf produces one row per distinct
// key, sorted by bytes descending with the key as tie-break so output is
// deterministic despite Go's randomised map iteration order.
//
// Rates are recomputed from the summed counters over dur rather than summed
// per row, so the result stays right when the rows are interval deltas.
func aggregateStats(stats []statEntry, keyOf func(statEntry) string, dur float64) []aggEntry {
	if keyOf == nil {
		total := aggEntry{Flows: new(uint64)}

		for i := range stats {
			total.Bytes += stats[i].Bytes
			total.Packets += stats[i].Packets
			*total.Flows++
		}

		total.setRates(dur)

		return []aggEntry{total}
	}

	byKey := make(map[string]*aggEntry)

	for i := range stats {
		key := keyOf(stats[i])
		if key == "" {
			key = aggUnknown
		}

		e, ok := byKey[key]
		if !ok {
			e = &aggEntry{Key: key, Flows: new(uint64)}
			byKey[key] = e
		}

		e.Bytes += stats[i].Bytes
		e.Packets += stats[i].Packets
		*e.Flows++
	}

	out := make([]aggEntry, 0, len(byKey))

	for _, e := range byKey {
		e.setRates(dur)
		out = append(out, *e)
	}

	slices.SortFunc(out, func(a, b aggEntry) int {
		// Bytes rather than Bitrate: identical ordering (shared duration), but
		// an integer compare sidesteps any float NaN ordering concern.
		if c := cmp.Compare(b.Bytes, a.Bytes); c != 0 {
			return c
		}

		return strings.Compare(a.Key, b.Key)
	})

	return out
}

// outputAggPlain formats aggregate rows as plain text, mirroring the field
// order and separators of outputPlain so existing line-oriented parsers need
// no new grammar.
func outputAggPlain(m []aggEntry) string {
	var sb strings.Builder

	sb.Grow(len(m) * aggPerEntryHint)

	for _, v := range m {
		if v.Key != "" {
			sb.WriteString("key: ")
			sb.WriteString(v.Key)
			sb.WriteString(", ")
		}

		sb.WriteString("bitrate: ")
		sb.WriteString(formatBitrate(v.Bitrate))
		sb.WriteString(", pps: ")
		sb.WriteString(strconv.FormatFloat(v.Pps, 'f', 2, 64))
		sb.WriteString(", packets: ")
		sb.WriteString(strconv.FormatUint(v.Packets, 10))
		sb.WriteString(", bytes: ")
		sb.WriteString(strconv.FormatUint(v.Bytes, 10))

		// Absent in totals-only mode, where per-flow rows are never read.
		if v.Flows != nil {
			sb.WriteString(", flows: ")
			sb.WriteString(strconv.FormatUint(*v.Flows, 10))
		}

		sb.WriteByte('\n')
	}

	return sb.String()
}

// lossWarnShare is the unattributed byte share above which a per-flow report
// warns that LRU eviction dropped flows. Below it the gap is noise from
// traffic counted between the two map reads.
const lossWarnShare = 0.01

// unattributedShare returns the fraction of total bytes that no per-flow row
// accounts for. total comes from the eviction-proof total_count array, so a
// gap means pkt_count evicted flows (with their counters) under churn. Pass
// the rows before any filter, or filtered-out flows would count as lost.
func unattributedShare(total uint64, rows []statEntry) float64 {
	var sum uint64
	for i := range rows {
		sum += rows[i].Bytes
	}

	if total == 0 || sum >= total {
		return 0
	}

	return float64(total-sum) / float64(total)
}

// topRows truncates already-sorted rows to --top; n == 0 keeps all of them.
func topRows[T any](rows []T, n uint) []T {
	if n == 0 || uint(len(rows)) <= n {
		return rows
	}

	return rows[:n]
}

// filterRows drops rows rejected by keep in place; a nil keep keeps all.
func filterRows(rows []statEntry, keep func(statEntry) bool) []statEntry {
	if keep == nil {
		return rows
	}

	return slices.DeleteFunc(rows, func(e statEntry) bool { return !keep(e) })
}

// Load-time BPF filter capacities; must match FILTER_* in bpf/counter.h.
const (
	filterMaxNets    = 16
	bitmapWordBits   = 64
	filterPortWords  = 1 << 16 / bitmapWordBits
	filterProtoWords = 256 / bitmapWordBits
	byteHighBit      = 0x80
)

// flowFilterSpec is the parsed --host/--port/--proto filter. It drives both
// the userland predicate (match) and the BPF-side copy (applyFlowFilter in
// main.go); the BPF filter_match in bpf/counter_common.h must keep exactly
// the semantics of match, which is the half the unit tests can reach.
type flowFilterSpec struct {
	ports    map[uint16]struct{}
	protos   map[string]uint8 // canonical protoNames entry → IP protocol number
	prefixes []netip.Prefix
	netns    []uint32 // namespace inodes (--netns)
}

// buildFlowFilter compiles the --host, --port and --proto flags into one
// predicate. Each flag takes a comma-separated list and matches if any entry
// does; flags combine with AND. Returns nil when no filter is set, so callers
// can skip the per-row call entirely.
func buildFlowFilter(hosts, ports, protos string) (func(statEntry) bool, error) {
	f, err := parseFlowFilter(hosts, ports, protos, nil)
	if f == nil || err != nil {
		return nil, err
	}

	return f.match, nil
}

// parseFlowFilter parses the filter flags; nil (and no error) means no filter.
func parseFlowFilter(hosts, ports, protos string, netns []uint32) (*flowFilterSpec, error) {
	f := &flowFilterSpec{netns: netns}

	for h := range strings.SplitSeq(hosts, ",") {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}

		p, err := parseHostOrPrefix(h)
		if err != nil {
			return nil, err
		}

		f.prefixes = append(f.prefixes, p)
	}

	if len(f.prefixes) > filterMaxNets {
		return nil, fmt.Errorf("%w: %d given", errTooManyHosts, len(f.prefixes))
	}

	for p := range strings.SplitSeq(ports, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}

		lo, hi, err := parsePortRange(p)
		if err != nil {
			return nil, fmt.Errorf("port %q: %w", p, err)
		}

		if f.ports == nil {
			f.ports = make(map[uint16]struct{})
		}

		// The BPF side is a 65536-bit bitmap, so a range costs nothing there.
		for n := int(lo); n <= int(hi); n++ {
			f.ports[uint16(n)] = struct{}{} //nolint:gosec // n is within [lo, hi]
		}
	}

	for p := range strings.SplitSeq(protos, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}

		name, num, ok := lookupProto(p)
		if !ok {
			return nil, fmt.Errorf("%w: %q", errUnknownProto, p)
		}

		if f.protos == nil {
			f.protos = make(map[string]uint8)
		}

		f.protos[name] = num

		// Retransmits are part of their TCP connection, as in portKey.
		if num == protoTCPNum {
			f.protos[protoRetx] = protoTCPRetx
		}
	}

	if f.prefixes == nil && f.ports == nil && f.protos == nil && f.netns == nil {
		return nil, nil //nolint:nilnil // nil spec means "no filter"
	}

	return f, nil
}

// parsePortRange parses a port ("443") or an inclusive range ("8000-8100").
func parsePortRange(s string) (uint16, uint16, error) {
	a, b, isRange := strings.Cut(s, "-")

	lo, err := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	if err != nil {
		return 0, 0, err
	}

	if !isRange {
		return uint16(lo), uint16(lo), nil
	}

	hi, err := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	if err != nil {
		return 0, 0, err
	}

	if hi < lo {
		return 0, 0, errPortRangeOrder
	}

	return uint16(lo), uint16(hi), nil
}

var (
	errPortRangeOrder = errors.New("range end is below its start")
	errTooManyHosts   = fmt.Errorf("at most %d --host entries are supported", filterMaxNets)
	errUnknownProto   = errors.New("unknown protocol")
)

// lookupProto resolves a protocol name case-insensitively against the names
// pktstat-bpf prints, returning the canonical name and its number.
func lookupProto(name string) (string, uint8, bool) {
	for i, n := range protoNames {
		if n != "" && strings.EqualFold(n, name) {
			return n, uint8(i), true
		}
	}

	return "", 0, false
}

// match reports whether e passes the filter. Keep in lockstep with the BPF
// filter_match.
func (f *flowFilterSpec) match(e statEntry) bool {
	if f.protos != nil {
		if _, ok := f.protos[e.Proto]; !ok {
			return false
		}
	}

	if f.netns != nil && !slices.Contains(f.netns, e.Netns) {
		return false
	}

	if f.ports != nil {
		if !hasL4Ports(e.Proto) {
			return false
		}

		_, src := f.ports[e.SrcPort]
		_, dst := f.ports[e.DstPort]

		if !src && !dst {
			return false
		}
	}

	return f.prefixes == nil || slices.ContainsFunc(f.prefixes, func(p netip.Prefix) bool {
		return p.Contains(e.SrcIP) || p.Contains(e.DstIP)
	})
}

// bpfFilterNet mirrors the BPF filter_net struct. Byte arrays rather than the
// generated [4]uint32 words keep the in6_addr byte order verbatim, so the
// kernel's word-wise compare against key bytes is endian-independent.
type bpfFilterNet struct {
	Addr [16]byte
	Mask [16]byte
}

// bpfNets renders the prefixes as pre-masked IPv4-mapped/IPv6 address and
// mask pairs, matching how statkey stores addresses.
func (f *flowFilterSpec) bpfNets() [filterMaxNets]bpfFilterNet {
	var out [filterMaxNets]bpfFilterNet

	for i, p := range f.prefixes {
		bits := p.Bits()
		if p.Addr().Is4() {
			bits += ipv4MappedBits
		}

		out[i].Addr = p.Masked().Addr().As16()

		for b := range bits {
			out[i].Mask[b/bitsPerByte] |= byteHighBit >> (b % bitsPerByte)
		}
	}

	return out
}

// bpfPorts and bpfProtos render the sets as the BPF-side bitmaps.
func (f *flowFilterSpec) bpfPorts() [filterPortWords]uint64 {
	var out [filterPortWords]uint64

	for p := range f.ports {
		out[p/bitmapWordBits] |= 1 << (p % bitmapWordBits)
	}

	return out
}

func (f *flowFilterSpec) bpfNetns() [filterMaxNetns]uint32 {
	var out [filterMaxNetns]uint32

	copy(out[:], f.netns)

	return out
}

func (f *flowFilterSpec) bpfProtos() [filterProtoWords]uint64 {
	var out [filterProtoWords]uint64

	for _, n := range f.protos {
		out[n/bitmapWordBits] |= 1 << (n % bitmapWordBits)
	}

	return out
}

// ipv4MappedBits is the length of the ::ffff:0:0/96 IPv4-mapped prefix.
const ipv4MappedBits = 96

var errShortMappedPrefix = errors.New("IPv4-mapped prefix shorter than /96 mixes IPv4 and IPv6 space")

// parseHostOrPrefix accepts a bare address as a single-host prefix, so
// --host 10.0.0.1 and --host 10.0.0.0/8 both work. Prefixes are masked, so a
// sloppy 10.1.2.3/8 still means 10.0.0.0/8.
//
// IPv4-mapped input (::ffff:10.0.0.0/104) is converted to plain IPv4
// (10.0.0.0/8). Rows carry unmapped IPv4 addresses, and netip never matches
// those against an IPv6 prefix, while the BPF filter (which compares the
// mapped bytes) would — the two filters would disagree.
func parseHostOrPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("host %q: %w", s, err)
		}

		if p.Addr().Is4In6() {
			if p.Bits() < ipv4MappedBits {
				return netip.Prefix{}, fmt.Errorf("host %q: %w", s, errShortMappedPrefix)
			}

			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-ipv4MappedBits)
		}

		return p.Masked(), nil
	}

	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("host %q: %w", s, err)
	}

	a = a.Unmap()

	return netip.PrefixFrom(a, a.BitLen()), nil
}

// flowID identifies a per-flow row across snapshots for --interval deltas.
// AppProto is deliberately absent: it can appear mid-flow once the L7 sniffer
// sees a payload, and that must not look like a brand-new flow.
type flowID struct {
	SrcIP    netip.Addr
	DstIP    netip.Addr
	SrcMAC   string
	DstMAC   string
	Proto    string
	Dir      string
	Comm     string
	Reason   string
	Iface    string
	CGroupID uint64
	Netns    uint32
	Pid      int32
	SrcPort  uint16
	DstPort  uint16
}

// flowCounters is the cumulative state remembered per flow between intervals.
type flowCounters struct {
	bytes, packets uint64
}

// flowDeltas turns cumulative per-flow rows into per-interval deltas in place,
// recomputing rates over dur and dropping flows idle for the whole interval.
// prev is replaced with this snapshot's counters, so flows that vanished
// (closed or evicted) stop being tracked — unless partial is set, meaning the
// map read aborted midway: a flow absent from a partial read may still exist,
// and forgetting it would replay its whole counter as one false spike later.
//
// A counter lower than last time means pkt_count evicted the flow and it was
// re-created; its whole current value is then new traffic.
func flowDeltas(rows []statEntry, prev *map[flowID]flowCounters, dur float64, partial bool) []statEntry {
	next := make(map[flowID]flowCounters, len(rows))

	if partial {
		maps.Copy(next, *prev)
	}

	n := 0

	for i := range rows {
		e := &rows[i]
		id := flowID{
			SrcIP: e.SrcIP, DstIP: e.DstIP, SrcMAC: e.SrcMAC, DstMAC: e.DstMAC, Proto: e.Proto, Dir: e.Dir, Comm: e.Comm,
			CGroupID: e.cgroupID, Pid: e.Pid, SrcPort: e.SrcPort, DstPort: e.DstPort,
			Reason: e.Reason, Netns: e.Netns, Iface: e.Iface,
		}
		cur := flowCounters{bytes: e.Bytes, packets: e.Packets}
		next[id] = cur

		p, seen := (*prev)[id]
		if seen && cur.bytes >= p.bytes && cur.packets >= p.packets {
			e.Bytes -= p.bytes
			e.Packets -= p.packets
		}

		e.Bitrate = bitsPerByte * float64(e.Bytes) / dur

		// Idle flows go; a failed connection (no packets, ever) is reported
		// in the interval it first appears in.
		if e.Packets != 0 || (e.ConnFail != "" && !seen) {
			rows[n] = *e
			n++
		}
	}

	*prev = next

	return rows[:n]
}

// protoSort and appProtoSort order rows by protocol name, busiest first
// within a protocol, for the TUI's grouping-at-a-glance sort keys.
func protoSort(stats []statEntry) {
	slices.SortFunc(stats, func(a, b statEntry) int {
		if c := strings.Compare(a.Proto, b.Proto); c != 0 {
			return c
		}

		return cmp.Compare(b.Bitrate, a.Bitrate)
	})
}

func appProtoSort(stats []statEntry) {
	slices.SortFunc(stats, func(a, b statEntry) int {
		if c := strings.Compare(a.AppProto, b.AppProto); c != 0 {
			return c
		}

		return cmp.Compare(b.Bitrate, a.Bitrate)
	})
}
