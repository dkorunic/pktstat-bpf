// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"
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
