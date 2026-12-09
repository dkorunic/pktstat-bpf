// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"testing"
)

func TestParseMark(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in         string
		mark, mask uint32
		err        bool
	}{
		{in: "0x10", mark: 0x10, mask: 0xffffffff},
		{in: "0", mark: 0, mask: 0xffffffff},
		{in: "0xa00/0xf00", mark: 0xa00, mask: 0xf00},
		{in: "0xa05/0xf00", err: true}, // bit outside the mask: never matches in iptables
		{in: "16/255", mark: 16, mask: 255},
		{in: "1/0", err: true},
		{in: "x", err: true},
		{in: "0x100000000", err: true},
	}

	for _, tt := range tests {
		mark, mask, err := parseMark(tt.in)
		if tt.err {
			if !errors.Is(err, errBadMark) {
				t.Errorf("parseMark(%q) error = %v, want errBadMark", tt.in, err)
			}

			continue
		}

		if err != nil || mark != tt.mark || mask != tt.mask {
			t.Errorf("parseMark(%q) = %#x/%#x, %v; want %#x/%#x", tt.in, mark, mask, err, tt.mark, tt.mask)
		}
	}
}

func TestParseNetnsList(t *testing.T) {
	t.Parallel()

	got, err := parseNetnsList("4026531840, 4026532000,")
	if err != nil || len(got) != 2 || got[0] != 4026531840 || got[1] != 4026532000 {
		t.Fatalf("parseNetnsList = %v, %v", got, err)
	}

	if _, err := parseNetnsList("1,2,3,4,5,6,7,8,9"); !errors.Is(err, errTooManyNetns) {
		t.Errorf("9 entries: error = %v, want errTooManyNetns", err)
	}

	if _, err := parseNetnsList("no-such-netns-name"); err == nil {
		t.Error("unknown name: want an error")
	}
}

func TestNetnsFilterMatch(t *testing.T) {
	t.Parallel()

	f, err := parseFlowFilter("", "", "", []uint32{7, 9})
	if err != nil || f == nil {
		t.Fatalf("parseFlowFilter = %v, %v", f, err)
	}

	for ns, want := range map[uint32]bool{7: true, 9: true, 8: false, 0: false} {
		if got := f.match(statEntry{Netns: ns}); got != want {
			t.Errorf("match(netns %d) = %v, want %v", ns, got, want)
		}
	}

	if enc := f.bpfNetns(); enc[0] != 7 || enc[1] != 9 || enc[2] != 0 {
		t.Errorf("bpfNetns = %v", enc)
	}
}

func TestNetnsLabelAndDropReason(t *testing.T) { //nolint:paralleltest // sets dropReasonNames
	if got := netnsLabel(statEntry{Netns: 5, NetnsName: "pkns"}); got != "pkns" {
		t.Errorf("named: %q", got)
	}

	if got := netnsLabel(statEntry{Netns: 5}); got != "5" {
		t.Errorf("unnamed: %q", got)
	}

	if got := netnsLabel(statEntry{}); got != "" {
		t.Errorf("unset: %q", got)
	}

	saved := dropReasonNames
	defer func() { dropReasonNames = saved }()

	dropReasonNames = map[uint32]string{0: "NOT_DROPPED_YET", 6: "NETFILTER_DROP"}

	for r, want := range map[uint32]string{0: "unknown", 6: "NETFILTER_DROP", 999: "reason-999"} {
		if got := dropReasonName(r); got != want {
			t.Errorf("dropReasonName(%d) = %q, want %q", r, got, want)
		}
	}
}
