// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"log"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// extFloorMajor/Minor: below 5.10 the packet programs with --resolve or --tls
// exceed the verifier's 1M-instruction budget once the newer L7 signatures
// and VXLAN/Geneve decoding are in (measured with bpfcompat: 4.18, 5.4 and
// 5.8 fail, 5.10 and later pass), and a failed attempt can cost a large
// verifier log first, so those kernels skip straight to the reduced build.
const (
	extFloorMajor = 5
	extFloorMinor = 10
)

// loadPacketObjects loads a TC, XDP or cgroup_skb spec. ext_enabled (the
// newer L7 signatures and tunnel decoding) is cleared up front where it is
// known not to fit, and again if the verifier still runs out of budget
// (E2BIG), with a warning either way.
func loadPacketObjects(name string, spec *ebpf.CollectionSpec, objs any) error {
	if (resolving || tlsInfoOn) && kernelBefore(extFloorMajor, extFloorMinor) && clearExt(spec) {
		log.Printf("Warning: kernel before %d.%d: %s L7 detection limited to the original protocols and VXLAN/Geneve not decoded",
			extFloorMajor, extFloorMinor, name)
	}

	err := spec.LoadAndAssign(objs, nil)
	if !errors.Is(err, unix.E2BIG) || !clearExt(spec) {
		return err
	}

	log.Printf("Warning: %s program too large for this kernel's verifier: L7 detection limited to the original protocols and VXLAN/Geneve not decoded", name)

	return spec.LoadAndAssign(objs, nil)
}

// clearExt sets ext_enabled to 0, reporting whether it was set before.
func clearExt(spec *ebpf.CollectionSpec) bool {
	v, ok := spec.Variables["ext_enabled"]
	if !ok || v == nil {
		return false
	}

	var cur uint8

	err := v.Get(&cur)
	if err != nil || cur == 0 {
		return false
	}

	return v.Set(uint8(0)) == nil
}

// kernelBefore reports whether the running kernel is older than
// major.minor; false when the release cannot be parsed.
func kernelBefore(major, minor int) bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}

	return releaseBefore(unix.ByteSliceToString(u.Release[:]), major, minor)
}

// releaseBefore compares a uname release ("5.4.0-216-generic",
// "4.18.0-553.el8_10.x86_64") with major.minor.
func releaseBefore(rel string, major, minor int) bool {
	fields := strings.SplitN(rel, ".", 3) //nolint:mnd // major, minor, rest
	if len(fields) < 2 {                  //nolint:mnd // major and minor
		return false
	}

	maj, err1 := strconv.Atoi(fields[0])

	minorDigits := strings.TrimRightFunc(fields[1], func(r rune) bool { return r < '0' || r > '9' })

	mnr, err2 := strconv.Atoi(minorDigits)
	if err1 != nil || err2 != nil {
		return false
	}

	return maj < major || (maj == major && mnr < minor)
}
