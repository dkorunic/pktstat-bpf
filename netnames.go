// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// --netnames FILE: named address ranges ("office", "zoom", "aws"), one name
// per line followed by its CIDRs, so traffic can be totalled per range with
// --aggregate-by srcnetname/dstnetname/netnamepair. The kernel never sees
// them: rows already carry both addresses.

// netNameCacheMax bounds the per-address memo; reset wholesale when full.
const netNameCacheMax = 1 << 16

// mappedV4Bits is the ::ffff:0:0/96 prefix of an IPv4-mapped IPv6 address.
const mappedV4Bits = 96

type netNamePrefix struct {
	name string
	p    netip.Prefix
}

type netNameTable struct {
	memo     map[netip.Addr]string
	prefixes []netNamePrefix // longest prefix first
	mu       sync.Mutex
}

// netNames is nil without --netnames.
var netNames *netNameTable

var (
	errNetNameNoCIDR = errors.New("want a name and at least one CIDR")
	errNetNamesEmpty = errors.New("no ranges")
)

// parseNetNames reads "name cidr [cidr...]" lines; blank lines and text
// after '#' are ignored. A name may repeat across lines.
func parseNetNames(r io.Reader) (*netNameTable, error) {
	t := &netNameTable{memo: make(map[netip.Addr]string)}
	sc := bufio.NewScanner(r)

	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")

		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}

		if len(f) == 1 {
			return nil, fmt.Errorf("line %d: %w", n, errNetNameNoCIDR)
		}

		for _, s := range f[1:] {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				a, aerr := netip.ParseAddr(s)
				if aerr != nil {
					return nil, fmt.Errorf("line %d: %w", n, err)
				}

				p = netip.PrefixFrom(a, a.BitLen())
			}

			// Lookups unmap addresses, so an IPv4-mapped range must too.
			if a := p.Addr(); a.Is4In6() && p.Bits() >= mappedV4Bits {
				p = netip.PrefixFrom(a.Unmap(), p.Bits()-mappedV4Bits)
			}

			t.prefixes = append(t.prefixes, netNamePrefix{name: f[0], p: p.Masked()})
		}
	}

	if err := sc.Err(); err != nil {
		return nil, err
	}

	if len(t.prefixes) == 0 {
		return nil, errNetNamesEmpty
	}

	slices.SortStableFunc(t.prefixes, func(a, b netNamePrefix) int { return cmp.Compare(b.p.Bits(), a.p.Bits()) })

	return t, nil
}

// lookup names a by its longest matching range ("" for none).
//
// ponytail: linear scan behind a per-address memo; a trie if a range list
// of many thousands ever meets as many distinct addresses.
func (t *netNameTable) lookup(a netip.Addr) string {
	if t == nil || !a.IsValid() {
		return ""
	}

	a = a.Unmap()

	t.mu.Lock()
	defer t.mu.Unlock()

	if name, ok := t.memo[a]; ok {
		return name
	}

	var name string

	for _, np := range t.prefixes {
		if np.p.Contains(a) {
			name = np.name

			break
		}
	}

	if len(t.memo) >= netNameCacheMax {
		clear(t.memo)
	}

	t.memo[a] = name

	return name
}

// netNamePair is the --aggregate-by netnamepair key: both ends' names in a
// fixed order, so the two directions of a conversation total together.
func netNamePair(e statEntry) string {
	if e.SrcNetName == "" && e.DstNetName == "" {
		return ""
	}

	a, b := cmp.Or(e.SrcNetName, aggUnknown), cmp.Or(e.DstNetName, aggUnknown)

	if b < a {
		a, b = b, a
	}

	return a + " <-> " + b
}
