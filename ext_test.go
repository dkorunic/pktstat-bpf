// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestReleaseBefore(t *testing.T) {
	t.Parallel()

	for rel, want := range map[string]bool{
		"4.18.0-553.el8_10.x86_64": true,
		"5.4.0-216-generic":        true,
		"5.8.0-63-generic":         true,
		"5.10.0-35-amd64":          false,
		"5.15.0-140-generic":       false,
		"6.12.48+deb13-amd64":      false,
		"6":                        false,
		"garbage":                  false,
	} {
		if got := releaseBefore(rel, extFloorMajor, extFloorMinor); got != want {
			t.Errorf("releaseBefore(%q) = %v, want %v", rel, got, want)
		}
	}
}

// Every packet object carries ext_enabled, and clearExt flips it once.
func TestClearExt(t *testing.T) {
	t.Parallel()

	for name, load := range map[string]func() (*ebpf.CollectionSpec, error){"tc": loadTc, "xdp": loadXdp, "cgroupSkb": loadCgroupSkb} {
		spec, err := load()
		if err != nil {
			t.Fatal(err)
		}

		if !clearExt(spec) || clearExt(spec) {
			t.Errorf("%s: clearExt should succeed once", name)
		}
	}
}
