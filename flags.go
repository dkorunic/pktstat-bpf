// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"log"
	"math"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/peterbourgon/ff/v4"
	"github.com/peterbourgon/ff/v4/ffhelp"
)

const (
	defaultIface                          = "eth0"
	defaultTimeout                        = 10 * time.Minute
	defaultRefresh                        = 1 * time.Second
	defaultXDPMode                        = "auto"
	XDPAttachModeNone link.XDPAttachFlags = 0
)

var (
	ifname, xdpMode, useCGroup, aggregateBy, exitOver, exitOverPPS             *string
	filterHost, filterPort, filterProto                                        *string
	jsonOutput, version, help, useXDP, useKProbes, enableTUI, noARP, aggregate *bool
	timeout, refresh, interval                                                 *time.Duration
	maxEntries, topN                                                           *uint
	xdpAttachFlags                                                             link.XDPAttachFlags
	aggregateKeyFn                                                             func(statEntry) string
	flowFilter                                                                 func(statEntry) bool
	flowFilterCfg                                                              *flowFilterSpec
	exitOverBps, exitOverPPSVal                                                float64
)

// envVarPrefix namespaces flag environment variables: --max-entries is read
// from PKTSTAT_MAX_ENTRIES. An explicit command-line flag always wins.
const envVarPrefix = "PKTSTAT"

// fatalFlagf reports a flag error on stderr and exits 1. Stderr, not stdout: a
// script capturing --json output must never parse an error message as data.
func fatalFlagf(format string, args ...any) {
	_, _ = fmt.Fprintf(os.Stderr, "Error "+format+"\n", args...)

	os.Exit(1)
}

func parseFlags() {
	fs := ff.NewFlagSet("pktstat-bpf")

	help = fs.Bool('?', "help", "display help")
	jsonOutput = fs.Bool('j', "json", "if true, output in JSON format")
	useCGroup = fs.String('c', "cgroup", "", "the path to a CGroup V2 to measure statistics on")
	useXDP = fs.Bool('x', "xdp", "if true, use XDP instead of TC (this disables egress statistics)")
	useKProbes = fs.Bool('k', "kprobes", "if true, use KProbes for per-process TCP/UDP/ICMP statistics")
	enableTUI = fs.Bool('g', "tui", "if true, enable TUI")

	version = fs.BoolLong("version", "display program version")

	ifname = fs.String('i', "iface", findFirstEtherIface(), "interface(s) to read from, comma-separated (TC/XDP)")
	xdpMode = fs.StringLong("xdp_mode", defaultXDPMode, "XDP attach mode (auto, generic, native or offload; native and offload require NIC driver support)")

	refresh = fs.Duration('r', "refresh", defaultRefresh, "refresh interval in TUI")
	timeout = fs.Duration('t', "timeout", defaultTimeout, "timeout for packet capture in CLI (0 = run until interrupted)")
	interval = fs.DurationLong("interval", 0,
		"in CLI, print per-interval deltas every DURATION instead of one report at exit (0 = disabled)")

	maxEntries = fs.UintLong("max-entries", 0,
		"override pkt_count, flow_app_proto and sock_info map max_entries (0 = compile-time default)")
	topN = fs.UintLong("top", 0, "show only the top N rows (0 = all)")
	noARP = fs.BoolLong("no-arp", "disable ARP capture in TC/XDP modes (skips parse_arp dispatch)")

	aggregate = fs.Bool('a', "aggregate", "if true, output aggregate totals instead of per-flow rows")
	aggregateBy = fs.StringLong("aggregate-by", "",
		"aggregate grouped by a key (implies --aggregate); one of: "+strings.Join(aggregateKeys(), ", "))
	exitOver = fs.StringLong("exit-over", "",
		"exit with status 2 if the aggregate bitrate exceeds this threshold, e.g. 100Mbps (implies --aggregate)")
	exitOverPPS = fs.StringLong("exit-over-pps", "",
		"exit with status 2 if the aggregate packet rate exceeds this threshold, e.g. 50k (implies --aggregate)")

	filterHost = fs.StringLong("host", "", "only show flows whose source or destination is in these comma-separated IPs/CIDRs")
	filterPort = fs.StringLong("port", "", "only show TCP/UDP flows whose source or destination port is in this comma-separated list")
	filterProto = fs.StringLong("proto", "", "only show flows of these comma-separated protocols, e.g. tcp,udp,icmpv4")

	var err error

	err = ff.Parse(fs, os.Args[1:], ff.WithEnvVarPrefix(envVarPrefix))
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s\n", ffhelp.Flags(fs))

		fatalFlagf("%v", err)
	}

	if *help {
		fmt.Printf("%s\n", ffhelp.Flags(fs))

		os.Exit(0)
	}

	if *version {
		fmt.Printf("pktstat-bpf %v %v%v, built on: %v\n", GitTag, GitCommit, GitDirty, BuildTime)

		os.Exit(0)
	}

	// MaxEntries is a uint32: a larger value would silently wrap (2^32+1 → 1).
	if *maxEntries > math.MaxUint32 {
		fatalFlagf("invalid --max-entries %d: must be at most %d", *maxEntries, uint64(math.MaxUint32))
	}

	// time.NewTicker panics on a non-positive interval.
	if *enableTUI && *refresh <= 0 {
		fatalFlagf("invalid --refresh %v: must be positive", *refresh)
	}

	switch *xdpMode {
	case "", "auto", "best":
		// Kernel picks Native, falls back to Generic.
		xdpAttachFlags = XDPAttachModeNone
	case "generic":
		xdpAttachFlags = link.XDPGenericMode
	case "native", "driver":
		// Requires NIC driver XDP support.
		xdpAttachFlags = link.XDPDriverMode
	case "offload", "hardware":
		// Requires HW XDP support.
		xdpAttachFlags = link.XDPOffloadMode
	default:
		fatalFlagf("invalid XDP mode: %v, pick from: auto, generic, native or offload", *xdpMode)
	}

	flowFilterCfg, err = parseFlowFilter(*filterHost, *filterPort, *filterProto)
	if err != nil {
		fatalFlagf("invalid filter: %v", err)
	}

	if flowFilterCfg != nil {
		flowFilter = flowFilterCfg.match
	}

	// --aggregate-by implies --aggregate; resolving here keeps main() free of
	// flag validation and fails fast on a typo rather than silently totalling.
	if *aggregateBy != "" {
		*aggregate = true

		var ok bool
		if aggregateKeyFn, ok = aggKeyFunc(*aggregateBy); !ok {
			fatalFlagf("invalid aggregate key: %v, pick from: %v", *aggregateBy, strings.Join(aggregateKeys(), ", "))
		}
	}

	// --exit-over implies --aggregate too, and composes with --aggregate-by:
	// grouped rows are then checked individually. Parsed here so a malformed
	// threshold fails immediately rather than after the capture window.
	if *exitOver != "" {
		*aggregate = true

		exitOverBps, err = parseBitrate(*exitOver)
		if err != nil {
			fatalFlagf("invalid --exit-over threshold %q: %v", *exitOver, err)
		}
	}

	if *exitOverPPS != "" {
		*aggregate = true

		exitOverPPSVal, err = parsePacketRate(*exitOverPPS)
		if err != nil {
			fatalFlagf("invalid --exit-over-pps threshold %q: %v", *exitOverPPS, err)
		}
	}

	if *enableTUI {
		*timeout = 0

		// --aggregate-by picks the TUI's initial grouped view (aggregateKeyFn
		// stays set for that); the plain total, thresholds and interval
		// reports need a CLI run that terminates.
		if (*aggregate && aggregateKeyFn == nil) || *exitOver != "" || *exitOverPPS != "" || *interval > 0 {
			log.Printf("Warning: --aggregate, --exit-over, --exit-over-pps and --interval are ignored in TUI mode")
		}

		*aggregate = false
		*exitOver = ""
		*exitOverPPS = ""
		*interval = 0
	}
}
