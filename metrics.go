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
	"strconv"
	"strings"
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
		if err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
			return "", err
		}

		groups = aggregateStats(filterRows(rows, flowFilter), aggregateKeyFn, runDuration(start))
	}

	return formatMetrics(total, *aggregateBy, groups) + formatProgStats(readProgStats()) + formatNamesLost(), nil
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
