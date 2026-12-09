// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestFormatMetricsTotalsOnly(t *testing.T) {
	t.Parallel()

	got := formatMetrics(aggEntry{Bytes: 1500, Packets: 3}, "", nil)

	for _, want := range []string{
		"# TYPE pktstat_bytes_total counter\npktstat_bytes_total 1500\n",
		"# TYPE pktstat_packets_total counter\npktstat_packets_total 3\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}

	if strings.Contains(got, "pktstat_group_") {
		t.Errorf("group series without --aggregate-by:\n%s", got)
	}
}

func TestFormatMetricsGroups(t *testing.T) {
	t.Parallel()

	flows := uint64(2)
	groups := []aggEntry{
		{Key: "curl", Bytes: 100, Packets: 2, Flows: &flows},
		{Key: `we"ird\name` + "\n", Bytes: 7, Packets: 1}, // Flows unknown → 0
	}

	got := formatMetrics(aggEntry{Bytes: 107, Packets: 3}, "comm", groups)

	for _, want := range []string{
		`pktstat_group_bytes_total{comm="curl"} 100` + "\n",
		`pktstat_group_packets_total{comm="curl"} 2` + "\n",
		`pktstat_group_flows{comm="curl"} 2` + "\n",
		`pktstat_group_bytes_total{comm="we\"ird\\name\n"} 7` + "\n",
		`pktstat_group_flows{comm="we\"ird\\name\n"} 0` + "\n",
		"# TYPE pktstat_group_flows gauge\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestTrackPrograms(t *testing.T) { //nolint:paralleltest // sets the package-level ownProgs
	saved := ownProgs

	t.Cleanup(func() { ownProgs = saved })

	ownProgs = nil

	type progs struct {
		A *ebpf.Program `ebpf:"tc_ingress"`
		B *ebpf.Program `ebpf:"tc_egress"`
		C *ebpf.Program `ebpf:"unused"`
	}

	type objs struct {
		progs

		M *ebpf.Map `ebpf:"pkt_count"`
	}

	trackPrograms(&objs{progs: progs{A: &ebpf.Program{}, B: &ebpf.Program{}}}) //nolint:modernize // the embedding is the point

	names := make([]string, 0, len(ownProgs))
	for _, p := range ownProgs {
		names = append(names, p.name)
	}

	if !slices.Equal(names, []string{tcProgTcIngress, "tc_egress"}) {
		t.Errorf("tracked %v", names)
	}
}

func TestFormatProgStats(t *testing.T) {
	t.Parallel()

	if got := formatProgStats(nil); got != "" {
		t.Errorf("no stats rendered %q", got)
	}

	got := formatProgStats([]progStat{{name: "tc_ingress", runs: 4, runtime: 1500 * time.Microsecond}})
	for _, want := range []string{
		`pktstat_bpf_prog_runs_total{prog="tc_ingress"} 4`,
		`pktstat_bpf_prog_run_seconds_total{prog="tc_ingress"} 0.0015`,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestFormatNamesLost(t *testing.T) { //nolint:paralleltest // sets the package-level resolving, tlsInfoOn
	saved, savedTLS := resolving, tlsInfoOn

	t.Cleanup(func() { resolving, tlsInfoOn = saved, savedTLS; namesLost.Store(0) })

	resolving, tlsInfoOn = false, false

	if got := formatNamesLost(); got != "" {
		t.Errorf("without --resolve/--tls: %q", got)
	}

	namesLost.Store(3)

	// --tls alone reads the same event buffer, so it can lose events too.
	for _, on := range [][2]bool{{true, false}, {false, true}} {
		resolving, tlsInfoOn = on[0], on[1]

		if got := formatNamesLost(); !strings.Contains(got, "pktstat_resolve_events_lost_total 3\n") {
			t.Errorf("resolve=%v tls=%v: got %q", on[0], on[1], got)
		}
	}
}

// An evicted flow must not take its bytes out of a group counter: a drop
// reads as a counter reset in Prometheus. A group whose flows are all gone
// is dropped; one reappearing later starts a new series.
func TestGroupTotalsMonotonic(t *testing.T) {
	t.Parallel()

	g := groupTotals{prev: map[flowID]flowCounters{}, total: map[string]*aggEntry{}}
	byComm := func(e statEntry) string { return e.Comm }
	row := func(comm string, port uint16, bytes uint64) statEntry {
		return statEntry{Comm: comm, Proto: protoTCP, SrcPort: port, Bytes: bytes, Packets: 1 + bytes/100}
	}
	check := func(got []aggEntry, want map[string][2]uint64) {
		t.Helper()

		if len(got) != len(want) {
			t.Fatalf("groups %+v, want %v", got, want)
		}

		for _, e := range got {
			if w := want[e.Key]; e.Bytes != w[0] || *e.Flows != w[1] {
				t.Errorf("%s: bytes %d flows %d, want %v", e.Key, e.Bytes, *e.Flows, w)
			}
		}
	}

	check(g.update([]statEntry{row("curl", 1, 1000), row("curl", 2, 500), row("ssh", 3, 200)}, byComm, false),
		map[string][2]uint64{"curl": {1500, 2}, "ssh": {200, 1}})

	// Flow 2 evicted, flow 1 grew, ssh gone: curl keeps flow 2's 500 bytes.
	check(g.update([]statEntry{row("curl", 1, 1300)}, byComm, false),
		map[string][2]uint64{"curl": {1800, 1}})

	// Flow 1 evicted and recreated (its counter went down): all of it is new.
	check(g.update([]statEntry{row("curl", 1, 100), row("ssh", 3, 50)}, byComm, false),
		map[string][2]uint64{"curl": {1900, 1}, "ssh": {50, 1}})
}
