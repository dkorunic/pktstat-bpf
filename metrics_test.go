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

func TestFormatNamesLost(t *testing.T) { //nolint:paralleltest // sets the package-level resolving
	saved := resolving

	t.Cleanup(func() { resolving = saved; namesLost.Store(0) })

	resolving = false

	if got := formatNamesLost(); got != "" {
		t.Errorf("without --resolve: %q", got)
	}

	resolving = true

	namesLost.Store(3)

	if got := formatNamesLost(); !strings.Contains(got, "pktstat_resolve_events_lost_total 3\n") {
		t.Errorf("got %q", got)
	}
}
