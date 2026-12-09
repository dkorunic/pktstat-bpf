// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

//go:build ignore

#pragma once

#define s6_addr in6_u.u6_addr8
#define s6_addr16 in6_u.u6_addr16
#define s6_addr32 in6_u.u6_addr32
#define inet_num sk.__sk_common.skc_num

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define TC_ACT_UNSPEC -1
#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_ICMPV6 58

#define OK 1
#define NOK 0
#define ALLOW_PKT 1
#define ALLOW_SK 1

#define TASK_COMM_LEN 16
#define MAX_ENTRIES 131072

// IPv6 extension header protocol numbers
#define IPPROTO_HOPOPTS 0
#define IPPROTO_ROUTING 43
#define IPPROTO_FRAGMENT 44
#define IPPROTO_DSTOPTS 60

// Non-zero offset => octets after the IP header are payload, not an L4
// header; only fragment 0 carries one.
#define IP4_FRAG_OFFSET_MASK 0x1FFF // iphdr.frag_off low 13 bits (RFC 791)
#define IP6_FRAG_OFFSET_MASK 0xFFF8 // frag hdr bits 15..3 (RFC 8200 §4.5)
#define IP4_MF 0x2000               // iphdr.frag_off more-fragments bit
#define IP6_MF 0x0001               // frag hdr M bit
// Datagrams whose later fragments are still to come; see frag_ports.
#define FRAG_MAX_ENTRIES 8192

// ARP EtherType (RFC 826).
#define ETH_P_ARP 0x0806

// Below 0x0600 the Ethernet type field is an 802.3 length (LLC follows);
// the kernel then sets skb->protocol to ETH_P_802_2.
#define ETH_P_802_3_MIN 0x0600
#define ETH_P_802_2 0x0004

// VLAN tag EtherTypes (802.1Q single, 802.1ad outer).
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8

// IP protocols decoded beyond TCP/UDP/ICMP.
#define IPPROTO_GRE 47
#define IPPROTO_ESP 50
#define IPPROTO_AH 51
#define IPPROTO_OSPF 89

// Synthetic statkey.proto values (254 IANA-reserved, 253/252 unassigned).
// 254=ARP (L2-only). 253=TCP retransmission. 252=any other non-IP frame:
// MACs in srcip/dstip bytes 0-5, EtherType in src_port (ETH_P_802_2 for
// LLC, whose DSAP goes in dst_port).
#define PROTO_ARP_FAKE 254
#define PROTO_TCP_RETX 253
#define PROTO_L2_FAKE 252

// statkey.dir: traffic direction relative to the observed host/interface.
// 0 (DIR_UNKNOWN) only appears if a writer forgets to set it.
#define DIR_UNKNOWN 0
#define DIR_IN 1
#define DIR_OUT 2

// Load-time flow filter capacities; must match filterMaxNets/filterPortWords
// in output.go.
#define FILTER_MAX_NETS 16
#define FILTER_PORT_WORDS 1024 // 65536-bit port bitmap
#define FILTER_PROTO_WORDS 4   // 256-bit IP protocol bitmap
#define FILTER_MAX_NETNS 8

// GRE flag bits (RFC 2784/2890). Stored in dst_port by parse_gre.
#define GRE_FLAG_CHECKSUM 0x8000
#define GRE_FLAG_KEY 0x2000
#define GRE_FLAG_SEQUENCE 0x1000

// L7 app-proto IDs; mirror appProto* in helpers.go.
#define APP_PROTO_UNKNOWN   0
#define APP_PROTO_HTTP      1
#define APP_PROTO_TLS       2
#define APP_PROTO_QUIC      3
#define APP_PROTO_SSH       4
#define APP_PROTO_RDP       5
#define APP_PROTO_POSTGRES  6
#define APP_PROTO_MQTT      7
#define APP_PROTO_WIREGUARD 8
#define APP_PROTO_MEMCACHED 9
#define APP_PROTO_ISOTSAP   10
#define APP_PROTO_DNP3      11
#define APP_PROTO_OPCUA     12
#define APP_PROTO_IEC104    13
#define APP_PROTO_MYSQL     14
#define APP_PROTO_REDIS     15
#define APP_PROTO_KAFKA     16
#define APP_PROTO_MONGODB   17
#define APP_PROTO_SMB       18
#define APP_PROTO_KERBEROS  19

// L4 payload peek size; 12 covers QUIC version + HTTP/TLS 5-byte disambig.
#define L7_PEEK_LEN 12
// Shortest payload still sniffed: an 8-byte Postgres SSLRequest/GSSENCRequest.
// A short peek can confirm a signature but never caches UNKNOWN (l7_store).
#define L7_SHORT_PEEK_LEN 8

// DNS tracking: server port, header size, and outstanding-query capacity.
#define DNS_PORT 53
#define DNS_HDR_LEN 12
// --resolve: DNS messages are copied to userspace up to this many bytes.
#define DNS_MSG_MAX 512
// --resolve: a TLS ClientHello is copied up to this many bytes, for its SNI.
// A post-quantum key share pushes a hello past one segment, and some clients
// randomise extension order, so the SNI can be in a later segment: packet
// modes then send those too (hello_cont), as NAME_EV_TLS_CONT events.
#define TLS_HELLO_MAX 2048
// The largest ClientHello record followed across segments (TLS caps a record
// at 16 KiB plus its 5-byte header).
#define TLS_RECORD_MAX (16384 + 5)
#define HELLO_CONT_ENTRIES 1024
#define TLS_HS_CLIENT_HELLO 1
#define TLS_HS_SERVER_HELLO 2

// Tunnels whose inner 5-tuple is recorded in flow_tunnel (packet modes).
#define VXLAN_PORT 4789
#define GENEVE_PORT 6081

// dns_event.kind: what the copied bytes are.
#define NAME_EV_DNS 0 // a DNS response message
#define NAME_EV_TLS 1 // a TLS record holding a ClientHello or ServerHello
#define NAME_EV_TLS_CONT 2 // the next segment of a ClientHello cut short

// RTTs above this (µs) are discarded as junk rather than annotated.
#define RTT_MAX_US (60 * 1000000U)

#define DNS_PENDING_ENTRIES 16384

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
