// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"log"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
)

// bpfStatsRunTime is BPF_STATS_RUN_TIME, spelled out: x/sys/unix defines it
// only for Linux, and the tests also build elsewhere.
const bpfStatsRunTime = 0

// --bpf-stats: what pktstat-bpf's own programs cost. The kernel times every
// BPF program run while BPF_ENABLE_STATS is held (5.8+); each program's
// cumulative run time and count are then in its info.

type progStat struct {
	name    string
	runs    uint64
	runtime time.Duration
}

type namedProg struct {
	prog *ebpf.Program
	name string
}

// ownProgs are the loaded programs, named by their C function names.
var ownProgs []namedProg

// trackPrograms records the *ebpf.Program fields of a bpf2go objects struct
// (walking its embedded Programs struct) under their `ebpf` tag names.
func trackPrograms(objs any) {
	trackProgramFields(reflect.ValueOf(objs).Elem())
}

// trackProgramFields walks v by reflect.Value: bpf2go embeds its Programs
// struct unexported, and only its exported fields may be read out.
func trackProgramFields(v reflect.Value) {
	for i := range v.NumField() {
		f, sf := v.Field(i), v.Type().Field(i)

		switch {
		case sf.Anonymous && f.Kind() == reflect.Struct:
			trackProgramFields(f)
		case sf.IsExported() && sf.Type == reflect.TypeFor[*ebpf.Program]() && !f.IsNil():
			ownProgs = append(ownProgs, namedProg{prog: f.Interface().(*ebpf.Program), name: sf.Tag.Get("ebpf")}) //nolint:forcetypeassert // type checked above
		}
	}
}

// enableBPFStats turns on run-time accounting under --bpf-stats and returns
// the func that turns it off again. Failing only loses the report.
func enableBPFStats() func() {
	if !*bpfStats {
		return func() {}
	}

	c, err := ebpf.EnableStats(bpfStatsRunTime)
	if err != nil {
		log.Printf("Warning: --bpf-stats unavailable (needs kernel 5.8+): %v", err)

		return func() {}
	}

	return func() { _ = c.Close() }
}

// readProgStats returns the programs that ran, costliest first.
func readProgStats() []progStat {
	var out []progStat

	for _, p := range ownProgs {
		st, err := p.prog.Stats()
		if err == nil && st.RunCount > 0 {
			out = append(out, progStat{name: p.name, runs: st.RunCount, runtime: st.Runtime})
		}
	}

	slices.SortFunc(out, func(a, b progStat) int { return cmp.Compare(b.runtime, a.runtime) })

	return out
}

// logProgStats prints the report to stderr, clear of --json on stdout.
func logProgStats() {
	if !*bpfStats {
		return
	}

	for _, s := range readProgStats() {
		log.Printf("eBPF %s: %d runs, %v total, %v/run", s.name, s.runs, s.runtime, s.runtime/time.Duration(s.runs)) //nolint:gosec // runs > 0, far below MaxInt64
	}
}

// formatProgStats renders the per-program series for --metrics.
func formatProgStats(stats []progStat) string {
	if len(stats) == 0 {
		return ""
	}

	var sb strings.Builder

	writeHeader(&sb, "pktstat_bpf_prog_runs_total", "counter", "Runs of each pktstat-bpf eBPF program (--bpf-stats).")

	for _, s := range stats {
		writeSample(&sb, "pktstat_bpf_prog_runs_total", "prog", s.name, s.runs)
	}

	writeHeader(&sb, "pktstat_bpf_prog_run_seconds_total", "counter", "Run time of each pktstat-bpf eBPF program (--bpf-stats).")

	for _, s := range stats {
		sb.WriteString(`pktstat_bpf_prog_run_seconds_total{prog="` + promEscaper.Replace(s.name) + `"} `)
		sb.WriteString(strconv.FormatFloat(s.runtime.Seconds(), 'g', -1, 64))
		sb.WriteByte('\n')
	}

	return sb.String()
}
