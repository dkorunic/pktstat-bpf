// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

//go:build cgo

package sniffc

/*
#cgo CFLAGS: -I${SRCDIR}/../../bpf -Wall -Werror
#include <stdbool.h>
#include <stdint.h>

typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;

#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

#include "counter.h"
#include "sniff.h"

static __u8 sniff(const __u8 *peek, __u32 len, __u8 l4, __u32 l7_len) {
	__u8 buf[L7_PEEK_LEN] = {0}; // zero-padded, as the BPF callers do
	for (__u32 i = 0; i < len && i < L7_PEEK_LEN; i++) {
		buf[i] = peek[i];
	}
	return sniff_app_proto(buf, len, l4, l7_len);
}

static __u16 crc(const __u8 *hdr) { return dnp3_crc(hdr); }
*/
import "C"

import "unsafe"

// PeekLen is L7_PEEK_LEN: the most bytes sniff_app_proto ever looks at.
const PeekLen = C.L7_PEEK_LEN

// Sniff runs the C sniff_app_proto over peek (at most PeekLen bytes) of a
// payload l7Len bytes long (0 = unknown).
func Sniff(peek []byte, l4proto uint8, l7Len uint32) uint8 {
	if len(peek) == 0 {
		return uint8(C.sniff(nil, 0, C.__u8(l4proto), C.__u32(l7Len)))
	}

	n := min(len(peek), PeekLen)

	return uint8(C.sniff((*C.__u8)(unsafe.Pointer(&peek[0])), C.__u32(n), C.__u8(l4proto), C.__u32(l7Len)))
}

// DNP3CRC runs the C dnp3_crc over an 8-byte DNP3 link header.
func DNP3CRC(hdr [8]byte) uint16 {
	return uint16(C.crc((*C.__u8)(unsafe.Pointer(&hdr[0]))))
}
