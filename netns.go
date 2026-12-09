// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/btf"
)

// netnsKey names the namespace column, aggregation key and output field.
const netnsKey = "netns"

// netnsDir is where `ip netns add` pins named network namespaces.
const netnsDir = "/run/netns"

// filterMaxNetns must match FILTER_MAX_NETNS in bpf/counter.h.
const filterMaxNetns = 8

var (
	errTooManyNetns = fmt.Errorf("at most %d --netns entries are supported", filterMaxNetns)
	errBadMark      = errors.New("expected MARK or MARK/MASK, e.g. 0x10 or 0xa00/0xf00")
)

// selfNetns is the namespace pktstat-bpf runs in; plain output omits it so
// that host rows stay short.
var selfNetns uint32

// nsInode returns the inode of a namespace file (/proc/PID/ns/net, a bind
// mount under /run/netns): the same number the BPF side records.
func nsInode(path string) (uint32, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, err
	}

	return uint32(st.Ino), nil //nolint:gosec // nsfs inodes are 32-bit (ns_common.inum)
}

// parseNetnsList resolves --netns entries: an inode number, a path to a
// namespace file, or a name under /run/netns.
func parseNetnsList(list string) ([]uint32, error) {
	var out []uint32

	for s := range strings.SplitSeq(list, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}

		if n, err := strconv.ParseUint(s, 10, 32); err == nil {
			out = append(out, uint32(n))

			continue
		}

		path := s
		if !strings.Contains(s, "/") {
			path = filepath.Join(netnsDir, s)
		}

		ino, err := nsInode(path)
		if err != nil {
			return nil, fmt.Errorf("netns %q: %w", s, err)
		}

		out = append(out, ino)
	}

	if len(out) > filterMaxNetns {
		return nil, fmt.Errorf("%w: %d given", errTooManyNetns, len(out))
	}

	return out, nil
}

// readNetnsNames maps the inodes of /run/netns entries to their names.
// Re-read on every map read, so namespaces added mid-run get named; it is
// one small directory listing.
func readNetnsNames() map[uint32]string {
	entries, _ := os.ReadDir(netnsDir) // missing directory: no named namespaces
	names := make(map[uint32]string, len(entries)+1)

	// PID 1's namespace (the host's, outside a container) is never pinned
	// under /run/netns; name it so it does not show as a bare inode.
	if ino, err := nsInode("/proc/1/ns/net"); err == nil {
		names[ino] = "init"
	}

	for _, e := range entries {
		if ino, err := nsInode(filepath.Join(netnsDir, e.Name())); err == nil {
			names[ino] = e.Name()
		}
	}

	return names
}

// netnsLabel is how a namespace is shown: its name, else its inode, and ""
// for 0 (not recorded in this mode).
func netnsLabel(e statEntry) string {
	switch {
	case e.Netns == 0:
		return ""
	case e.NetnsName != "":
		return e.NetnsName
	default:
		return strconv.FormatUint(uint64(e.Netns), 10)
	}
}

// parseMark parses --mark MARK[/MASK]; MASK defaults to all bits.
func parseMark(s string) (uint32, uint32, error) {
	m, k, hasMask := strings.Cut(s, "/")

	v, err := strconv.ParseUint(strings.TrimSpace(m), 0, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", errBadMark, err)
	}

	msk := uint64(^uint32(0))

	if hasMask {
		msk, err = strconv.ParseUint(strings.TrimSpace(k), 0, 32)
		if err != nil {
			return 0, 0, fmt.Errorf("%w: %w", errBadMark, err)
		}

		if msk == 0 {
			return 0, 0, fmt.Errorf("%w: mask 0 matches everything", errBadMark)
		}
	}

	// iptables (xt_mark) compares (mark & mask) == value unmasked, so a value
	// with bits outside the mask never matches there; masking them off here
	// would silently match a wider set instead.
	if v&^msk != 0 {
		return 0, 0, fmt.Errorf("%w: value %#x has bits outside mask %#x", errBadMark, v, msk)
	}

	return uint32(v), uint32(msk), nil
}

// dropReasonPrefix is stripped from the kernel's enum names for display.
const dropReasonPrefix = "SKB_DROP_REASON_"

// loadDropReasons reads the names of enum skb_drop_reason from the running
// kernel's BTF, so new reasons are named without a pktstat-bpf release.
// Returns nil when the kernel has no such enum (before 5.17).
func loadDropReasons() map[uint32]string {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil
	}

	var reasons *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &reasons); err != nil {
		return nil
	}

	names := make(map[uint32]string, len(reasons.Values))
	for _, v := range reasons.Values {
		names[uint32(v.Value)] = strings.TrimPrefix(v.Name, dropReasonPrefix) //nolint:gosec // enum fits u32
	}

	return names
}

// dropReasonNames is set in --drops mode; see dropReasonName.
var dropReasonNames map[uint32]string

// dropReasonName names a drop reason. 0 is what kernels before 5.17 report
// for every drop, as they record no reason at all.
func dropReasonName(r uint32) string {
	if name, ok := dropReasonNames[r]; ok && r != 0 {
		return name
	}

	if r == 0 {
		return "unknown"
	}

	return "reason-" + strconv.FormatUint(uint64(r), 10)
}
