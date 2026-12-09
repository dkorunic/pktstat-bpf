// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
)

const (
	metricsShutdownTimeout = 5 * time.Second
	metricsReadTimeout     = 10 * time.Second
)

// listenMetrics binds --metrics before anything is attached, so a busy or
// malformed address fails while exiting is still free of side effects.
func listenMetrics() net.Listener {
	if *metricsAddr == "" {
		return nil
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", *metricsAddr)
	if err != nil {
		log.Fatalf("Error listening on --metrics %q: %v", *metricsAddr, err)
	}

	return ln
}

// serveMetrics serves /metrics on ln and returns a stop function (a no-op
// when ln is nil). Stop waits for in-flight scrapes, so deferring it after the
// BPF objects' Close defers (it then runs first) keeps a scrape from reading
// a closed map.
func serveMetrics(ln net.Listener, pktCount, l7, totalCount *ebpf.Map, start time.Time) func() {
	if ln == nil {
		return func() {}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		body, err := scrapeMetrics(pktCount, l7, totalCount, start)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)

			return
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.WriteString(w, body)
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: metricsReadTimeout}

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("Error serving --metrics: %v", err)
		}
	}()

	log.Printf("Serving Prometheus metrics on http://%s/metrics", ln.Addr())

	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), metricsShutdownTimeout)
		defer cancel()

		_ = srv.Shutdown(ctx)
	}
}

// scrapeMetrics reads the counters for one scrape. The grand total comes from
// total_count (eviction-proof); per-group series exist only with
// --aggregate-by, since per-flow labels would be unbounded cardinality.
func scrapeMetrics(pktCount, l7, totalCount *ebpf.Map, start time.Time) (string, error) {
	total, err := readTotals(totalCount, start)
	if err != nil {
		return "", err
	}

	var groups []aggEntry

	if aggregateKeyFn != nil {
		rows, err := processMap(pktCount, l7, start, func([]statEntry) {}, nil)

		partial := errors.Is(err, ebpf.ErrIterationAborted)
		if err != nil && !partial {
			return "", err
		}

		groups = metricGroups.update(filterRows(rows, flowFilter), aggregateKeyFn, partial)
	}

	return formatMetrics(total, *aggregateBy, groups) + formatProgStats(readProgStats()) + formatNamesLost(), nil
}

// groupTotals keeps the --metrics group counters monotonic. pkt_count rows
// vanish under LRU eviction, so a sum over the current rows drops, and
// Prometheus reads any drop as a counter reset: rate() then shows a spike
// as large as the group. Each scrape instead adds the rows' growth since
// the previous one (flowDeltas), so an evicted flow's bytes stay counted.
// A group with no flows left is dropped (its series goes stale) rather than
// kept forever, which bounds memory by the live flows as before.
type groupTotals struct {
	prev  map[flowID]flowCounters
	total map[string]*aggEntry
	mu    sync.Mutex // scrapes may run concurrently
}

var metricGroups = groupTotals{prev: map[flowID]flowCounters{}, total: map[string]*aggEntry{}}

// update folds one scrape's cumulative, filtered rows into the totals and
// returns them sorted by key, each with its current flow count. partial
// marks an aborted map read: absent flows then keep their previous state.
func (g *groupTotals) update(rows []statEntry, keyOf func(statEntry) string, partial bool) []aggEntry {
	g.mu.Lock()
	defer g.mu.Unlock()

	// Flow counts from the cumulative rows, before flowDeltas drops the
	// ones idle since the last scrape.
	live := make(map[string]uint64)
	for _, e := range aggregateStats(rows, keyOf, 1) {
		live[e.Key] = *e.Flows
	}

	for _, d := range aggregateStats(flowDeltas(rows, &g.prev, 1, partial), keyOf, 1) {
		t, ok := g.total[d.Key]
		if !ok {
			t = &aggEntry{Key: d.Key}
			g.total[d.Key] = t
		}

		t.Bytes += d.Bytes
		t.Packets += d.Packets
	}

	out := make([]aggEntry, 0, len(live))

	for k, t := range g.total {
		n, ok := live[k]
		if !ok && !partial {
			delete(g.total, k)

			continue
		}

		e := *t
		e.Flows = &n
		out = append(out, e)
	}

	slices.SortFunc(out, func(a, b aggEntry) int { return strings.Compare(a.Key, b.Key) })

	return out
}

// formatMetrics renders the Prometheus text exposition format. keyName is
// the --aggregate-by key and becomes the label name of the group series;
// every aggregate key is already a valid label name.
//
// Group counters are sums over pkt_count, an LRU: an evicted flow makes its
// group's counter drop, which Prometheus reads as a counter reset. Raise
// --max-entries if the LRU-loss warning fires.
func formatMetrics(total aggEntry, keyName string, groups []aggEntry) string {
	var sb strings.Builder

	writeHeader(&sb, "pktstat_bytes_total", "counter", "Bytes counted since start, exact even under flow-table eviction.")
	writeSample(&sb, "pktstat_bytes_total", "", "", total.Bytes)
	writeHeader(&sb, "pktstat_packets_total", "counter", "Packets counted since start, exact even under flow-table eviction.")
	writeSample(&sb, "pktstat_packets_total", "", "", total.Packets)

	if keyName == "" {
		return sb.String()
	}

	families := [...]struct {
		name, typ, help string
		val             func(aggEntry) uint64
	}{
		{"pktstat_group_bytes_total", "counter", "Bytes per --aggregate-by group.", func(e aggEntry) uint64 { return e.Bytes }},
		{"pktstat_group_packets_total", "counter", "Packets per --aggregate-by group.", func(e aggEntry) uint64 { return e.Packets }},
		{"pktstat_group_flows", "gauge", "Flows per --aggregate-by group.", func(e aggEntry) uint64 {
			if e.Flows == nil {
				return 0
			}

			return *e.Flows
		}},
	}

	for _, f := range families {
		writeHeader(&sb, f.name, f.typ, f.help)

		for _, g := range groups {
			writeSample(&sb, f.name, keyName, g.Key, f.val(g))
		}
	}

	return sb.String()
}

func writeHeader(sb *strings.Builder, name, typ, help string) {
	sb.WriteString("# HELP " + name + " " + help + "\n# TYPE " + name + " " + typ + "\n")
}

func writeSample(sb *strings.Builder, name, label, value string, v uint64) {
	sb.WriteString(name)

	if label != "" {
		sb.WriteString("{" + label + `="` + promEscaper.Replace(value) + `"}`)
	}

	sb.WriteByte(' ')
	sb.WriteString(strconv.FormatUint(v, 10))
	sb.WriteByte('\n')
}

// promEscaper escapes a label value per the text exposition format.
var promEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
