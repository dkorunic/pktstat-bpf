// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

// Pure L7 signature matching, kept free of BPF helpers, maps and kernel
// types so that the same file also compiles for the host: the cgo test in
// internal/sniffc runs it against the Go mirror (sniffAppProtoGo).
// Needs only __u8/__u16/__u32, bool, IPPROTO_TCP/UDP and counter.h.

//go:build ignore

#pragma once

// CRC-16/DNP (reflected poly 0xA6BC) one nibble at a time.
static const __u16 dnp3_crc_nib[16] = {
    0x0000, 0xB26B, 0x29AF, 0x9BC4, 0x535E, 0xE135, 0x7AF1, 0xC89A,
    0xA6BC, 0x14D7, 0x8F13, 0x3D78, 0xF5E2, 0x4789, 0xDC4D, 0x6E26,
};

// dnp3_crc is CRC-16/DNP (init 0, inverted) over a DNP3 link header's first
// 8 bytes. Table-driven on purpose: the bitwise form's `poly & -(crc & 1)`
// compiles to a jump per bit (BPF has no cmov), and 64 of them in a row
// exhaust the verifier's 1M-instruction budget. Loads indexed by `& 0xF` add
// no paths.
static inline __attribute__((always_inline)) __u16 dnp3_crc(const __u8 *buf) {
  __u16 crc = 0;
// clang-only, and internal/sniffc builds this header with -Werror under
// whatever cc the host has: gcc rejects an unknown pragma.
#ifdef __clang__
#pragma unroll
#endif
  for (int i = 0; i < 8; i++) {
    crc ^= buf[i];
    crc = (crc >> 4) ^ dnp3_crc_nib[crc & 0xF];
    crc = (crc >> 4) ^ dnp3_crc_nib[crc & 0xF];
  }
  return ~crc;
}

// iec104_type_ok reports whether t is an ASDU type IEC 60870-5-101/104
// defines (process info, system info and parameters, file transfer).
static inline __attribute__((always_inline)) bool iec104_type_ok(__u8 t) {
  return (t >= 1 && t <= 21) || (t >= 30 && t <= 40) || (t >= 45 && t <= 51) ||
         (t >= 58 && t <= 64) || t == 70 || (t >= 100 && t <= 107) ||
         (t >= 110 && t <= 113) || (t >= 120 && t <= 127);
}

// SNIFF_EXT gates the signatures added after the first release (MySQL,
// Redis, Kafka, MongoDB, SMB, Kerberos); the BPF side maps it to a
// load-time constant so it can be folded away on old verifiers.
#ifndef SNIFF_EXT
#define SNIFF_EXT 1
#endif

// krb_tag reports whether t is the DER application tag of a Kerberos
// AS-REQ/AS-REP/TGS-REQ/TGS-REP (10..13) or KRB-ERROR (30).
static inline __attribute__((always_inline)) bool krb_tag(__u8 t) {
  return (t >= 0x6a && t <= 0x6d) || t == 0x7e;
}

// der_seq reports whether b opens a DER length (short, 0x81 or 0x82 form)
// followed by a SEQUENCE tag. Constant offsets only: older verifiers
// refuse a variable-offset stack read.
static inline __attribute__((always_inline)) bool der_seq(const __u8 *b) {
  return (b[0] < 0x80 && b[1] == 0x30) || (b[0] == 0x81 && b[2] == 0x30) ||
         (b[0] == 0x82 && b[3] == 0x30);
}

// der_total is the length of a DER length field at b plus the content it
// announces (0 for a form der_seq does not take).
static inline __attribute__((always_inline)) __u32 der_total(const __u8 *b) {
  if (b[0] < 0x80) {
    return 1 + (__u32)b[0];
  }
  if (b[0] == 0x81) {
    return 2 + (__u32)b[1];
  }
  if (b[0] == 0x82) {
    return 3 + (((__u32)b[1] << 8) | (__u32)b[2]);
  }
  return 0;
}

// sniff_app_proto identifies an APP_PROTO_* from a pre-read L7 payload
// prefix. l7_len is the whole L7 payload length of the segment or datagram
// (0 when unknown): length-prefixed protocols (Kafka, MongoDB, Kerberos)
// are only told from noise by their length field matching it. Pure logic over a fixed-size buffer — no memory access, no map
// calls. The caller is responsible for filling `buf` from packet payload
// (direct access in TC/XDP/CGroup-SKB) or kernel skb (bpf_probe_read_kernel
// in KProbes). Keep byte-identical with sniffAppProtoGo in sniff_test.go;
// TestSniffAppProtoMatchesC enforces it.
static inline __attribute__((always_inline)) __u8
sniff_app_proto(const __u8 *buf, __u32 peek_len, __u8 l4_proto,
                __u32 l7_len) {
  if (unlikely(peek_len < 5)) {
    return APP_PROTO_UNKNOWN;
  }

  __u32 w = ((__u32)buf[0] << 24) | ((__u32)buf[1] << 16) |
            ((__u32)buf[2] << 8) | (__u32)buf[3];
  __u8 b4 = buf[4];

  // DNP3 (TCP or UDP 20000): link header 05 64, length >= 5, and the
  // CRC-16/DNP over its first 8 bytes stored LE at bytes 8-9.
  if (peek_len >= L7_PEEK_LEN && buf[0] == 0x05 && buf[1] == 0x64 &&
      buf[2] >= 5 &&
      dnp3_crc(buf) == (__u16)(buf[8] | ((__u16)buf[9] << 8))) {
    return APP_PROTO_DNP3;
  }

  if (l4_proto == IPPROTO_TCP) {
    switch (w) {
    case 0x47455420: // "GET "
    case 0x50555420: // "PUT "
    case 0x50524920: // "PRI "
      return APP_PROTO_HTTP;
    case 0x504F5354: // "POST"
      if (b4 == ' ') return APP_PROTO_HTTP;
      break;
    case 0x48454144: // "HEAD"
      if (b4 == ' ') return APP_PROTO_HTTP;
      break;
    case 0x4F505449: // "OPTI"
      if (b4 == 'O') return APP_PROTO_HTTP;
      break;
    case 0x44454C45: // "DELE"
      if (b4 == 'T') return APP_PROTO_HTTP;
      break;
    case 0x50415443: // "PATC"
      if (b4 == 'H') return APP_PROTO_HTTP;
      break;
    case 0x434F4E4E: // "CONN"
      if (b4 == 'E') return APP_PROTO_HTTP;
      break;
    case 0x54524143: // "TRAC"
      if (b4 == 'E') return APP_PROTO_HTTP;
      break;
    case 0x48545450: // "HTTP"
      if (b4 == '/') return APP_PROTO_HTTP;
      break;
    case 0x5353482D: // "SSH-" — SSH version banner (SSH-2.0-*, SSH-1.5-*, …)
      return APP_PROTO_SSH;
    }

    // TLS record: type ∈ {0x14..0x17}, major=0x03, minor ∈ {0x00..0x04}.
    if ((buf[0] == 0x14 || buf[0] == 0x15 || buf[0] == 0x16 ||
         buf[0] == 0x17) &&
        buf[1] == 0x03 && buf[2] <= 0x04) {
      return APP_PROTO_TLS;
    }

    // TPKT v3 (03 00) + COTP CR/CC (E0/D0) at byte 5: RDP or ISO-on-TCP.
    // Byte 11 is the first COTP parameter: S7comm and IEC 61850 MMS open
    // with TPDU-size / TSAP params (C0/C1/C2); RDP with a cookie ('C'),
    // rdpNegReq/Rsp (01..03) or none. Needs the full peek to tell them apart.
    if (buf[0] == 0x03 && buf[1] == 0x00 && peek_len >= L7_PEEK_LEN &&
        (buf[5] == 0xE0 || buf[5] == 0xD0)) {
      return (buf[11] >= 0xC0 && buf[11] <= 0xC2) ? APP_PROTO_ISOTSAP
                                                  : APP_PROTO_RDP;
    }

    // TPKT + COTP DT (02 F0 80) carrying S7comm (0x32, ROSCTR 1/2/3/7) or
    // S7comm-plus (0x72, version 1..3): PLC sessions live for days, so they
    // are usually first seen mid-stream, long after the CR.
    if (buf[0] == 0x03 && buf[1] == 0x00 && peek_len >= L7_PEEK_LEN &&
        buf[4] == 0x02 && buf[5] == 0xF0 && buf[6] == 0x80 &&
        ((buf[7] == 0x32 &&
          (buf[8] == 1 || buf[8] == 2 || buf[8] == 3 || buf[8] == 7)) ||
         (buf[7] == 0x72 && buf[8] >= 1 && buf[8] <= 3))) {
      return APP_PROTO_ISOTSAP;
    }

    // Memcached binary: magic 0x80/0x81, opcode <= 0x26 (std+SASL), data_type=0.
    if (peek_len >= 6 && (buf[0] == 0x80 || buf[0] == 0x81) &&
        buf[1] <= 0x26 && buf[5] == 0x00) {
      return APP_PROTO_MEMCACHED;
    }

    if (peek_len >= 8) {
      __u32 w2 = ((__u32)buf[4] << 24) | ((__u32)buf[5] << 16) |
                 ((__u32)buf[6] << 8) | (__u32)buf[7];

      // Kafka request: BE size (excluding itself) = the rest of the segment,
      // ApiKey <= 74, ApiVersion <= 20, and a correlation id below 65536
      // except for ApiVersions (18) and Metadata (3). Ahead of PostgreSQL,
      // whose startup length includes itself.
      if (SNIFF_EXT && peek_len >= 10 && l7_len && w + 4 == l7_len && b4 == 0 &&
          buf[5] <= 74 && buf[6] == 0 && buf[7] <= 20 &&
          ((buf[8] == 0 && buf[9] == 0) || buf[5] == 18 || buf[5] == 3)) {
        return APP_PROTO_KAFKA;
      }

      // Kerberos over TCP: BE record length = the rest of the segment, then
      // a request/reply/error application tag and a SEQUENCE.
      if (SNIFF_EXT && peek_len >= 9 && l7_len && w + 4 == l7_len && krb_tag(b4) &&
          der_seq(buf + 5)) {
        return APP_PROTO_KERBEROS;
      }

      // SMB over NetBIOS session service: message type 0, then the SMB1
      // (\xffSMB), SMB2 (\xfeSMB) or SMB3 transform (\xfdSMB) magic.
      if (SNIFF_EXT && buf[0] == 0 &&
          (w2 == 0xFF534D42 || w2 == 0xFE534D42 || w2 == 0xFD534D42)) {
        return APP_PROTO_SMB;
      }

      // MySQL server greeting: 24-bit LE length, sequence 0, protocol 10,
      // then a version string ("8.0.36", "5.5.5-10.11.6-MariaDB").
      __u32 my_len = (__u32)buf[0] | ((__u32)buf[1] << 8) | ((__u32)buf[2] << 16);
      if (SNIFF_EXT && buf[3] == 0 && b4 == 0x0a && my_len >= 30 && my_len < 1024 &&
          (!l7_len || my_len + 4 == l7_len) && buf[5] >= '1' && buf[5] <= '9' &&
          (buf[6] == '.' ||
           (buf[6] >= '0' && buf[6] <= '9' && buf[7] == '.'))) {
        return APP_PROTO_MYSQL;
      }

      // Redis RESP request: an array header "*<n>\r\n" (n < 100) opening a
      // bulk string ("$").
      if (SNIFF_EXT && buf[0] == '*' && buf[1] >= '1' && buf[1] <= '9' &&
          ((buf[2] == '\r' && buf[3] == '\n' && b4 == '$') ||
           (buf[2] >= '0' && buf[2] <= '9' && buf[3] == '\r' && b4 == '\n' &&
            buf[5] == '$'))) {
        return APP_PROTO_REDIS;
      }

      // PostgreSQL: bytes[4:8] = v3.0 magic + len in [8, 16MiB), or SSL/GSS magic.
      if ((w2 == 0x00030000 && w > 7 && w < 0x01000000) ||
          w2 == 0x04D2162F || w2 == 0x04D2162E) {
        return APP_PROTO_POSTGRES;
      }

      // OPC UA binary: message type + chunk type ('F' final; MSG may also
      // be 'C'ontinued / 'A'borted) + LE u32 chunk size in [8, 16 MiB).
      __u32 t3 = w >> 8;
      __u32 sz = (__u32)b4 | ((__u32)buf[5] << 8) | ((__u32)buf[6] << 16);
      if (buf[7] == 0 && sz >= 8 &&
          (((t3 == 0x48454C || t3 == 0x41434B || t3 == 0x4F504E ||
             t3 == 0x434C4F || t3 == 0x455252 || t3 == 0x524845) &&
            buf[3] == 'F') || // HEL ACK OPN CLO ERR RHE
           (t3 == 0x4D5347 && // MSG
            (buf[3] == 'F' || buf[3] == 'C' || buf[3] == 'A')))) {
        return APP_PROTO_OPCUA;
      }

      // IEC 60870-5-104 I-frame: start 0x68, APDU length 10..253, I-format
      // control (bit 0 of octets 1 and 3 clear), a defined ASDU type, a
      // non-zero object count and cause of transmission 1..47. U/S frames
      // are 6 bytes, under the short peek, so only I-frames are seen.
      if (peek_len >= L7_PEEK_LEN && buf[0] == 0x68 && buf[1] >= 10 &&
          buf[1] <= 253 && !(buf[2] & 1) && !(b4 & 1) &&
          iec104_type_ok(buf[6]) && (buf[7] & 0x7F) && (buf[8] & 0x3F) >= 1 &&
          (buf[8] & 0x3F) <= 47) {
        return APP_PROTO_IEC104;
      }

      // MQTT CONNECT: 0x10 + rem-len<128 + name "MQTT" (v3.1.1/5.0) or "MQIsdp" (v3.1).
      if (buf[0] == 0x10 && (buf[1] & 0x80) == 0 && buf[2] == 0x00 &&
          b4 == 'M' && buf[5] == 'Q' &&
          ((buf[3] == 0x04 && buf[6] == 'T' && buf[7] == 'T') ||
           (buf[3] == 0x06 && buf[6] == 'I' && buf[7] == 's' && peek_len > 10 && buf[10] == 0x03))) {
        return APP_PROTO_MQTT;
      }

      // MongoDB request: LE messageLength = the whole segment (16 B to
      // 48 MiB), a non-zero requestID and responseTo 0. The opcode at
      // byte 12 is past the peek.
      __u32 mlen = (__u32)buf[0] | ((__u32)buf[1] << 8) | ((__u32)buf[2] << 16) |
                   ((__u32)buf[3] << 24);
      if (SNIFF_EXT && peek_len >= L7_PEEK_LEN && l7_len >= 16 &&
          l7_len <= (48U << 20) &&
          mlen == l7_len && w2 != 0 && buf[8] == 0 && buf[9] == 0 &&
          buf[10] == 0 && buf[11] == 0) {
        return APP_PROTO_MONGODB;
      }
    }
  }

  if (l4_proto == IPPROTO_UDP) {
    // DTLS record: TLS content types, major=0xFE, minor=0xFF (1.0) or 0xFD (1.2).
    if ((buf[0] == 0x14 || buf[0] == 0x15 || buf[0] == 0x16 ||
         buf[0] == 0x17) &&
        buf[1] == 0xFE && (buf[2] == 0xFF || buf[2] == 0xFD)) {
      return APP_PROTO_TLS;
    }

    // QUIC long header form (bit 7) + RFC 9000 fixed bit (bit 6).
    if ((buf[0] & 0xC0) == 0xC0) {
      __u32 v = ((__u32)buf[1] << 24) | ((__u32)buf[2] << 16) |
                ((__u32)buf[3] << 8) | (__u32)buf[4];
      // v=1 QUICv1, 0x6B3343CF QUICv2, 0 = version-negotiation sentinel.
      if (v == 0x00000001 || v == 0x6B3343CF || v == 0x00000000) {
        return APP_PROTO_QUIC;
      }
    }

    // WireGuard: LE type 1/2/3 (handshake/response/cookie); type 4 excluded.
    if (w == 0x01000000 || w == 0x02000000 || w == 0x03000000) {
      return APP_PROTO_WIREGUARD;
    }

    // Kerberos over UDP: a request/reply/error application tag whose DER
    // length covers exactly the datagram, then a SEQUENCE.
    if (SNIFF_EXT && krb_tag(buf[0]) && l7_len &&
        der_total(buf + 1) + 1 == l7_len &&
        der_seq(buf + 1)) {
      return APP_PROTO_KERBEROS;
    }
  }

  return APP_PROTO_UNKNOWN;
}
