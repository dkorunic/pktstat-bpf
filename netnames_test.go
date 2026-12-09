// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestNetNames(t *testing.T) {
	t.Parallel()

	tbl, err := parseNetNames(strings.NewReader(`
# comment
private 10.0.0.0/8 192.168.0.0/16 fc00::/7
office  10.1.0.0/16   # more specific than private
dns     1.1.1.1
mapped  ::ffff:172.16.0.0/108 # IPv4 range in mapped form
`))
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct{ addr, want string }{
		{"10.2.3.4", "private"},
		{"10.1.2.3", "office"},        // longest prefix wins over file order
		{"::ffff:10.1.2.3", "office"}, // rows carry IPv4 as mapped IPv6
		{"fd00::1", "private"},
		{"1.1.1.1", "dns"}, // bare address = host route
		{"8.8.8.8", ""},
		{"172.16.5.5", "mapped"},
	} {
		// Twice: the second answer comes from the memo.
		for range 2 {
			if got := tbl.lookup(netip.MustParseAddr(c.addr)); got != c.want {
				t.Errorf("%s: got %q, want %q", c.addr, got, c.want)
			}
		}
	}

	if (*netNameTable)(nil).lookup(netip.MustParseAddr("10.0.0.1")) != "" {
		t.Error("nil table must name nothing")
	}

	for _, bad := range []string{"", "# only\n", "lonely\n", "x 10.0.0.0/33\n", "x nonsense\n"} {
		if _, err := parseNetNames(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestNetNamePair(t *testing.T) {
	t.Parallel()

	out := statEntry{SrcNetName: "office", DstNetName: "zoom"}
	in := statEntry{SrcNetName: "zoom", DstNetName: "office"}

	if a, b := netNamePair(out), netNamePair(in); a != b || a != "office <-> zoom" {
		t.Errorf("pair keys %q / %q, want both \"office <-> zoom\"", a, b)
	}

	if got := netNamePair(statEntry{DstNetName: "zoom"}); got != "unknown <-> zoom" {
		t.Errorf("half-named: got %q", got)
	}

	if got := netNamePair(statEntry{}); got != "" {
		t.Errorf("unnamed: got %q, want empty", got)
	}
}

func TestNetNameAndCommunityIDOutput(t *testing.T) {
	t.Parallel()

	e := mkEntry("TCP", 34855, 80)
	e.SrcNetName, e.DstNetName, e.CommunityID = "office", "zoom", "1:abc="

	out := outputPlain([]statEntry{e}, false)
	for _, want := range []string{"srcNet: office", "dstNet: zoom", "communityId: 1:abc="} {
		if !strings.Contains(out, want) {
			t.Errorf("plain output missing %q in %s", want, out)
		}
	}

	js, err := json.Marshal(&e)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{`"srcNetName":"office"`, `"dstNetName":"zoom"`, `"communityId":"1:abc="`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("JSON missing %s in %s", want, js)
		}
	}
}
