// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

// Package sniffc compiles the BPF L7 sniffer (bpf/sniff.h) for the host, so
// tests can check the Go mirror against the real C. Test-only: nothing in
// the pktstat-bpf binary imports it, and without cgo it is empty.
package sniffc
