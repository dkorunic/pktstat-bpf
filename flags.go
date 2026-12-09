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
	filterHost, filterPort, filterProto, filterNetns, filterMark, metricsAddr  *string
	netNamesFile                                                               *string
	jsonOutput, version, help, useXDP, useKProbes, enableTUI, noARP, aggregate *bool
	useDrops, trackNAT, resolveFlag, bpfStats, communityIDFlag, tlsFlag        *bool
	timeout, refresh, interval                                                 *time.Duration
	maxEntries, topN                                                           *uint
	xdpAttachFlags                                                             link.XDPAttachFlags
	aggregateKeyFn                                                             func(statEntry) string
	flowFilter                                                                 func(statEntry) bool
	flowFilterCfg                                                              *flowFilterSpec
	exitOverBps, exitOverPPSVal                                                float64
	markValue, markMask                                                        uint32

	// dropsView is *useDrops, as a plain bool so that row decoding and
	// rendering work without parsed flags (tests).
	dropsView bool

	// resolving: --resolve, and rows to put the names on (not a bare total).
	resolving bool

	// withCommunityID is --community-id, a plain bool like dropsView.
	withCommunityID bool

	// tlsInfoOn: --tls, and rows to put the result on.
	tlsInfoOn bool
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
	useDrops = fs.BoolLong("drops", "count dropped packets per flow and kernel drop reason instead of traffic")

	version = fs.BoolLong("version", "display program version")

	ifname = fs.String('i', "iface", findFirstEtherIface(), "interface(s) to read from, comma-separated (TC/XDP)")
	xdpMode = fs.StringLong("xdp_mode", defaultXDPMode, "XDP attach mode (auto, generic, native or offload; native and offload require NIC driver support)")

	refresh = fs.Duration('r', "refresh", defaultRefresh, "refresh interval in TUI")
	timeout = fs.Duration('t', "timeout", defaultTimeout, "timeout for packet capture in CLI (0 = run until interrupted)")
	interval = fs.DurationLong("interval", 0,
		"in CLI, print per-interval deltas every DURATION instead of one report at exit (0 = disabled)")

	maxEntries = fs.UintLong("max-entries", 0,
		"override the size of the per-flow BPF maps (pkt_count, flow_app_proto, sock_info and the annotation maps; 0 = compile-time default)")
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
	filterPort = fs.StringLong("port", "", "only show TCP/UDP/SCTP flows whose source or destination port is in this comma-separated list of ports and ranges (e.g. 53,8000-8100)")
	filterProto = fs.StringLong("proto", "", "only show flows of these comma-separated protocols, e.g. tcp,udp,icmpv4")
	filterNetns = fs.StringLong("netns", "",
		"only count these comma-separated network namespaces: /run/netns names, inode numbers or "+
			"/proc/PID/ns/net paths (--kprobes, --cgroup, --drops)")
	netNamesFile = fs.StringLong("netnames", "",
		"name address ranges from FILE (lines of \"name cidr [cidr...]\") for the srcnetname, dstnetname and netnamepair aggregate keys")
	communityIDFlag = fs.BoolLong("community-id", "add each flow's Community ID (as Zeek, Suricata and Elastic compute it) to the output")
	tlsFlag = fs.BoolLong("tls", "show the TLS version and cipher each flow negotiated, and its ALPN protocol up to TLS 1.2, from the ServerHello")
	resolveFlag = fs.BoolLong("resolve", "name hosts from the DNS answers and TLS SNI seen in the captured traffic (no lookups are made)")
	bpfStats = fs.BoolLong("bpf-stats", "report the run time of pktstat-bpf's own eBPF programs at exit and under --metrics (kernel 5.8+)")
	trackNAT = fs.BoolLong("nat", "annotate flows with their NAT translation (kprobe on nf_nat_manip_pkt; needs the nf_nat module)")
	metricsAddr = fs.StringLong("metrics", "",
		"serve Prometheus metrics at http://ADDR/metrics, e.g. :9090 (per-group series with --aggregate-by)")
	filterMark = fs.StringLong("mark", "", "only count packets whose skb mark matches MARK[/MASK] (TC, --cgroup, --drops)")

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

	validateDurations()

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

	dropsView = *useDrops

	loadNetNames()

	withCommunityID = *communityIDFlag

	validateModeFlags()

	netns, err := parseNetnsList(*filterNetns)
	if err != nil {
		fatalFlagf("invalid --netns: %v", err)
	}

	if *filterMark != "" {
		markValue, markMask, err = parseMark(*filterMark)
		if err != nil {
			fatalFlagf("invalid --mark %q: %v", *filterMark, err)
		}
	}

	selfNetns, _ = nsInode("/proc/self/ns/net")

	flowFilterCfg, err = parseFlowFilter(*filterHost, *filterPort, *filterProto, netns)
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

	resolving = *resolveFlag && !aggregateTotalsOnly()
	tlsInfoOn = *tlsFlag && !aggregateTotalsOnly()
}

// validateDurations rejects durations that would silently mean something
// else: a negative --timeout or --interval acts as 0 (run until interrupted,
// no interval reports), and time.NewTicker panics on a non-positive --refresh.
func validateDurations() {
	if *timeout < 0 || *interval < 0 {
		fatalFlagf("invalid --timeout %v / --interval %v: must not be negative", *timeout, *interval)
	}

	if *enableTUI && *refresh <= 0 {
		fatalFlagf("invalid --refresh %v: must be positive", *refresh)
	}
}

// validateModeFlags rejects filters the selected capture mode cannot apply
// (mode precedence as in run: --drops > --cgroup > --kprobes > --xdp > TC).
// TC and XDP see one interface, so no namespace is recorded there; XDP runs
// before an skb (and its mark) exists, and the KProbes hooks mostly see
// sockets, not packets.
func validateModeFlags() {
	switch {
	case *useDrops, *useCGroup != "":
	case *useKProbes:
		if *filterMark != "" {
			fatalFlagf("--mark is not supported with --kprobes")
		}
	default:
		if *filterNetns != "" {
			fatalFlagf("--netns needs --kprobes, --cgroup or --drops")
		}

		if *useXDP && *filterMark != "" {
			fatalFlagf("--mark is not supported with --xdp")
		}
	}
}

// processInfoMode reports whether rows carry pid/comm/cgroup: KProbes and
// cgroup capture, unless --drops took precedence over them.
func processInfoMode() bool {
	return !dropsView && (*useKProbes || *useCGroup != "")
}

// loadNetNames reads the --netnames file, if any, into netNames.
func loadNetNames() {
	if *netNamesFile == "" {
		if strings.Contains(*aggregateBy, "netname") {
			fatalFlagf("--aggregate-by %s needs --netnames", *aggregateBy)
		}

		return
	}

	f, err := os.Open(*netNamesFile)
	if err != nil {
		fatalFlagf("invalid --netnames: %v", err)
	}

	netNames, err = parseNetNames(f)
	_ = f.Close()

	if err != nil {
		fatalFlagf("invalid --netnames %s: %v", *netNamesFile, err)
	}
}
