// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

var protoNames = func() [256]string {
	var a [256]string

	for k, v := range map[uint8]string{
		0:   "HOPOPT", // IPv6 hop-by-hop ext header (leaked when chain depth > unroll cap)
		1:   "ICMPv4",
		2:   "IGMP",
		3:   "GGP",
		4:   "IP-ENCAP",
		5:   "ST",
		6:   "TCP",
		8:   "EGP",
		9:   "IGP",
		12:  "PUP",
		17:  "UDP",
		20:  "HMP",
		22:  "XNS-IDP",
		27:  "RDP",
		29:  "ISO-TP4",
		33:  "DCCP",
		36:  "XTP",
		37:  "DDP",
		38:  "IDPR-CMTP",
		41:  "IPv6",
		43:  "IPv6-Route",
		44:  "IPv6-Frag",
		45:  "IDRP",
		46:  "RSVP",
		47:  "GRE",
		50:  "IPSEC-ESP",
		51:  "IPSEC-AH",
		57:  "SKIP",
		58:  "IPv6-ICMP",
		59:  "IPv6-NoNxt",
		60:  "IPv6-Opts",
		73:  "RSPF",
		81:  "VMTP",
		88:  "EIGRP",
		89:  "OSPFIGP",
		93:  "AX.25",
		94:  "IPIP",
		97:  "ETHERIP",
		98:  "ENCAP",
		99:  "Tailscale", // TSMP
		103: "PIM",
		108: "IPCOMP",
		112: "VRRP",
		115: "L2TP",
		124: "ISIS",
		132: "SCTP",
		133: "FC",
		135: "Mobility-Header",
		136: "UDPLite",
		137: "MPLS-in-IP",
		138: "MANET",
		139: "HIP",
		140: "Shim6",
		141: "WESP",
		142: "ROHC",
		143: "Ethernet",
		252: "L2",       // synthetic; non-IP frame keyed by EtherType
		253: "TCP-RETX", // synthetic; TCP retransmission
		254: "ARP",      // synthetic; not a real IP protocol
	} {
		a[k] = v
	}

	return a
}()

// protoToString converts a protocol number to its corresponding name.
//
// p: the protocol number to convert.
// string: the name of the protocol.
func protoToString(p uint8) string {
	if s := protoNames[p]; s != "" {
		return s
	}

	return "Unknown"
}

// ospfTypeNames indexes 1..5 to OSPF packet type names (RFC 2328 §A.3).
var ospfTypeNames = [...]string{"", "Hello", "DBDesc", "LSReq", "LSUpd", "LSAck"}

// ospfTypeName returns the name for an OSPF packet type. Out-of-range values
// fall back to the numeric string.
func ospfTypeName(t uint16) string {
	if int(t) >= 1 && int(t) < len(ospfTypeNames) {
		return ospfTypeNames[t]
	}

	return strconv.FormatUint(uint64(t), 10)
}

// igmpTypeName names an IGMP message type (RFC 1112, 2236, 3376); the
// version sits beside it, so queries of every version share one name.
// Unknown types fall back to hex.
func igmpTypeName(t uint16) string {
	switch t {
	case 0x11: //nolint:mnd // IGMP membership query
		return "query"
	case 0x12, 0x16, 0x22: //nolint:mnd // v1, v2 and v3 membership reports
		return "report"
	case 0x17: //nolint:mnd // v2 leave group
		return "leave"
	}

	return "0x" + strconv.FormatUint(uint64(t), 16)
}

// arpOpNames indexes ARP/RARP opcodes 1..4 (RFC 826 / RFC 903).
var arpOpNames = [...]string{"", "request", "reply", "rev-req", "rev-reply"}

func arpOpName(op uint16) string {
	if int(op) >= 1 && int(op) < len(arpOpNames) {
		return arpOpNames[op]
	}

	return strconv.FormatUint(uint64(op), 10)
}

// etherTypeNames maps EtherTypes, as seen in L2 rows and the GRE
// inner-protocol field. 0x0001/0x0004 are the kernel's skb->protocol values
// for 802.3 frames (ETH_P_802_3 / ETH_P_802_2).
var etherTypeNames = map[uint16]string{
	0x0001: "802.3",
	0x0004: "LLC",
	0x0800: "IPv4",
	0x0806: "ARP",
	0x22F0: "AVTP",
	0x6558: "TransEth",
	0x86DD: "IPv6",
	0x8809: "Slow", // LACP, marker, OAM
	0x8847: "MPLS",
	0x8848: "MPLS-MC",
	0x8863: "PPPoE-D",
	0x8864: "PPPoE-S",
	0x888E: "EAPOL",
	0x8892: "PROFINET",
	0x88A4: "EtherCAT",
	0x88B8: "GOOSE",
	0x88BA: "SV",
	0x88CC: "LLDP",
	0x88E3: "MRP",
	0x88E5: "MACsec",
	0x88F7: "PTP",
	0x893A: "IEEE1905",
}

func etherTypeName(t uint16) string {
	if s, ok := etherTypeNames[t]; ok {
		return s
	}

	return "0x" + strconv.FormatUint(uint64(t), 16)
}

// connFailNames mirror CONN_FAIL_* in bpf/kprobe.bpf.c.
var connFailNames = map[uint8]string{
	1: "refused",
	2: "reset",
	3: "timeout",
	4: "host-unreachable",
	5: "net-unreachable",
	6: "aborted", // closed by the application while connecting
}

func connFailName(r uint8) string {
	if s, ok := connFailNames[r]; ok {
		return s
	}

	return "other"
}

// ethPLLC is the L2-row EtherType slot for 802.3/LLC frames (ETH_P_802_2);
// their DSAP sits in the dst_port slot.
const ethPLLC = 0x0004

// llcSAPNames maps well-known LLC DSAPs.
var llcSAPNames = map[uint16]string{
	0x42: "STP",
	0xAA: "SNAP",
	0xE0: "IPX",
	0xF0: "NetBIOS",
	0xFE: "OSI", // IS-IS, ES-IS
}

// l2TypeName names an L2 row: its EtherType, plus the DSAP for LLC frames
// (absent in --drops, which has no MAC header to read it from).
func l2TypeName(etype, dsap uint16) string {
	s := etherTypeName(etype)
	if etype != ethPLLC || dsap == 0 {
		return s
	}

	if n, ok := llcSAPNames[dsap]; ok {
		return s + "/" + n
	}

	return s + "/0x" + strconv.FormatUint(uint64(dsap), 16)
}

// macFromKey formats the MAC an L2 row keeps in an address slot's first six
// bytes; "" when unset (--drops reads no MAC header).
func macFromKey(b [16]byte) string {
	if [6]byte(b[:6]) == [6]byte{} {
		return ""
	}

	return net.HardwareAddr(b[:6]).String()
}

// L7 app-proto IDs; must match APP_PROTO_* in bpf/counter.h.
const (
	appProtoUnknown   uint8 = 0
	appProtoHTTP      uint8 = 1
	appProtoTLS       uint8 = 2
	appProtoQUIC      uint8 = 3
	appProtoSSH       uint8 = 4
	appProtoRDP       uint8 = 5
	appProtoPostgres  uint8 = 6
	appProtoMQTT      uint8 = 7
	appProtoWireGuard uint8 = 8
	appProtoMemcached uint8 = 9
	appProtoISOTSAP   uint8 = 10
	appProtoDNP3      uint8 = 11
	appProtoOPCUA     uint8 = 12
	appProtoIEC104    uint8 = 13
	appProtoMySQL     uint8 = 14
	appProtoRedis     uint8 = 15
	appProtoKafka     uint8 = 16
	appProtoMongoDB   uint8 = 17
	appProtoSMB       uint8 = 18
	appProtoKerberos  uint8 = 19
)

// appProtoNames maps the app-proto enum to display strings. Unknown
// returns "" so callers can suppress the column / JSON field naturally.
var appProtoNames = [...]string{
	appProtoUnknown:   "",
	appProtoHTTP:      "HTTP",
	appProtoTLS:       "TLS",
	appProtoQUIC:      "QUIC",
	appProtoSSH:       "SSH",
	appProtoRDP:       "RDP",
	appProtoPostgres:  "PostgreSQL",
	appProtoMQTT:      "MQTT",
	appProtoWireGuard: "WireGuard",
	appProtoMemcached: "Memcached",
	appProtoISOTSAP:   "ISO-TSAP",
	appProtoDNP3:      "DNP3",
	appProtoOPCUA:     "OPC-UA",
	appProtoIEC104:    "IEC104",
	appProtoMySQL:     "MySQL",
	appProtoRedis:     "Redis",
	appProtoKafka:     "Kafka",
	appProtoMongoDB:   "MongoDB",
	appProtoSMB:       "SMB",
	appProtoKerberos:  "Kerberos",
}

// appProtoToString returns the display name for an L7 app-proto identifier.
// Out-of-range values return "" so they are omitted from output uniformly.
func appProtoToString(p uint8) string {
	if int(p) >= len(appProtoNames) {
		return ""
	}

	return appProtoNames[p]
}

// dirNames indexes statkey.dir (DIR_* in bpf/counter.h); 0 means unknown.
var dirNames = [...]string{"", "in", "out"}

// dirToString returns "in"/"out", or "" for an unknown direction so that it
// is omitted from output.
func dirToString(d uint8) string {
	if int(d) >= len(dirNames) {
		return ""
	}

	return dirNames[d]
}

// safeText escapes every byte outside printable ASCII as \xNN. Process names
// (prctl PR_SET_NAME) and cgroup names (delegated subtrees) are set by local
// users and end up on a terminal and in Prometheus labels, which reject
// invalid UTF-8: like DNS and SNI names, they must not carry escape
// sequences or arbitrary bytes there.
func safeText(s string) string {
	i := 0
	for i < len(s) && s[i] >= ' ' && s[i] <= '~' {
		i++
	}

	if i == len(s) {
		return s
	}

	const hexDigits = "0123456789abcdef"

	b := []byte(s[:i])

	for ; i < len(s); i++ {
		if c := s[i]; c >= ' ' && c <= '~' {
			b = append(b, c)
		} else {
			b = append(b, '\\', 'x', hexDigits[c>>4], hexDigits[c&0xf])
		}
	}

	return string(b)
}

// bytesToAddr decodes the BPF-side in6_addr-shaped storage into a netip.Addr,
// unmapping the v4-in-v6 prefix (::ffff:a.b.c.d) back to a 4-byte IPv4 address.
func bytesToAddr(addr [16]byte) netip.Addr {
	return netip.AddrFrom16(addr).Unmap()
}

// hasNetDriver reports whether /sys/class/net/<name>/device/driver exists.
// Pure virtual interfaces (veth, dummy, bridge, vxlan, …) don't expose a
// driver here, so this is a coarse "is this hardware-backed?" filter.
// Errors (non-Linux, missing sysfs) are treated as "no driver".
func hasNetDriver(name string) bool {
	_, err := os.Stat("/sys/class/net/" + name + "/device/driver")
	return err == nil
}

// findFirstEtherIface returns the name of the first interface that looks like
// a hardware Ethernet device: up, non-loopback, non-point-to-point, with a MAC
// address and a kernel driver. Virtual interfaces (docker, veth, dummy, vxlan,
// pure-tunnel) are skipped because attaching a TC/XDP program to them is
// almost never what the user wants. If nothing matches, the build-time
// defaultIface is returned and the user can override with -i.
func findFirstEtherIface() string {
	i, err := net.Interfaces()
	if err != nil {
		return defaultIface
	}

	for _, f := range i {
		if (f.Flags&net.FlagUp == 0) || (f.Flags&net.FlagLoopback) != 0 {
			continue
		}

		if f.Flags&net.FlagPointToPoint != 0 {
			continue
		}

		if len(f.HardwareAddr) == 0 {
			continue
		}

		if strings.Contains(f.Name, "docker") {
			continue
		}

		if !hasNetDriver(f.Name) {
			continue
		}

		return f.Name
	}

	return defaultIface
}

// dnsRcodeNames are the RFC 1035 / RFC 2136 response codes that fit the
// header's 4-bit field.
var dnsRcodeNames = [...]string{
	"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
	"YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE",
}

// dnsRcodeName names a DNS response code, falling back to RCODE<n>.
func dnsRcodeName(rcode uint8) string {
	if int(rcode) < len(dnsRcodeNames) {
		return dnsRcodeNames[rcode]
	}

	return "RCODE" + strconv.Itoa(int(rcode))
}

// tcpFlagNames is indexed by bit position in the TCP flags byte.
var tcpFlagNames = [...]string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}

// tcpFlagsString renders a TCP flags byte as "SYN|ACK"; "" for none.
func tcpFlagsString(flags uint8) string {
	var sb strings.Builder

	for i, name := range tcpFlagNames {
		if flags&(1<<i) == 0 {
			continue
		}

		if sb.Len() > 0 {
			sb.WriteByte('|')
		}

		sb.WriteString(name)
	}

	return sb.String()
}
