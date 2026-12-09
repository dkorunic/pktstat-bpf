// @license
// Copyright (C) 2024  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/hako/durafmt"
)

// exitThresholdExceeded is the status returned when --exit-over is set and the
// measured bitrate is above it. Deliberately distinct from 1, which means the
// tool failed: a monitoring script must be able to tell "traffic was high"
// from "the measurement never happened", or a permissions error would page
// someone about bandwidth. Mirrors the Nagios-plugin split between CRITICAL
// and UNKNOWN.
const exitThresholdExceeded = 2

// main is the entry point; it turns run's status into the process exit code.
//
// The split exists so that os.Exit is called in exactly one place, after run
// has returned and its defers have executed. Exiting from inside run would
// skip them, leaving eBPF links attached — for XDP that means a program still
// bound to the interface after the process is gone.
func main() {
	os.Exit(run())
}

// run loads the appropriate eBPF object file on demand based on the selected
// capture mode, removes resource limits for kernels <5.11, and attaches the
// eBPF programs to the relevant hooks.
//
// The packet capture methods are:
//
//   - XDP (if *useXDP is set)
//   - TC (if *useXDP is not set, default)
//   - KProbes w/ PID tracking (if *useKProbes is set)
//   - cgroup tracing (if *useCGroup is set)
//
// After starting the packet capture method, it waits for the context to be
// canceled, and then closes all the links and prints the final statistics.
//
// Returns the process exit code: 0 normally, exitThresholdExceeded when
// --exit-over is tripped, or 1 when the counters could not be read.
func run() int { //nolint:maintidx // the mode switch: each case wires one object's maps
	parseFlags()

	// Remove resource limits for kernels <5.11
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Error removing memlock: %v", err)
	}

	var links []link.Link

	defer func() {
		for _, l := range links {
			_ = l.Close()
		}
	}()

	warnOnMultipleCaptureModes()

	defer enableBPFStats()()

	metricsLn := listenMetrics()

	// Set below from whichever mode-specific BPF object is loaded.
	var (
		pktCount   *ebpf.Map
		l7Map      *ebpf.Map
		totalCount *ebpf.Map
		dnsEvents  *ebpf.Map // nil in --drops, which sees no DNS answers
	)

	switch {
	case *useDrops:
		dropSpec := loadAndPatchSpec("drop", loadDrop, 0)

		shrinkUnusedMaps(dropSpec, "flow_app_proto", "flow_rtt", "flow_dns", "dns_pending", "flow_tunnel")

		var objsDrop dropObjects
		if err := dropSpec.LoadAndAssign(&objsDrop, nil); err != nil {
			log.Fatalf("Error loading drop eBPF objects: %v", err) //nolint:gocritic
		}

		defer func() { _ = objsDrop.Close() }()

		trackPrograms(&objsDrop)

		pktCount = objsDrop.PktCount
		totalCount = objsDrop.TotalCount
		flowFirstMap = objsDrop.FlowFirst

		dropReasonNames = loadDropReasons()
		links = startDrops(objsDrop, links)

	case *useCGroup != "":
		// On failure we proceed with 0; BPF falls back to v1 task-walk.
		cgroupFsMagic, err := getCgroupFsMagic()
		if err != nil {
			log.Printf("Unable to identify cgroup fs magic: %v", err)
		}

		cgroupSkbSpec := loadAndPatchSpec("CGroupSKB", loadCgroupSkb, cgroupFsMagic)
		compat := applyCgroupCompat(cgroupSkbSpec)

		var objsCgroupSkb cgroupSkbObjects
		if err := loadPacketObjects("CGroupSKB", cgroupSkbSpec, &objsCgroupSkb); err != nil {
			log.Fatalf("Error loading CGroupSKB eBPF objects: %v", err)
		}

		defer func() { _ = objsCgroupSkb.Close() }()

		trackPrograms(&objsCgroupSkb)

		pktCount = objsCgroupSkb.PktCount
		l7Map = objsCgroupSkb.FlowAppProto
		totalCount = objsCgroupSkb.TotalCount
		flowFirstMap = objsCgroupSkb.FlowFirst
		flowRTTMap = objsCgroupSkb.FlowRtt
		flowDNSMap = objsCgroupSkb.FlowDns
		flowTunnelMap = objsCgroupSkb.FlowTunnel
		dnsEvents = objsCgroupSkb.DnsEvents

		cgroupSpec := loadAndPatchSpec("cgroup", loadCgroup, cgroupFsMagic)

		var objsCgroup cgroupObjects
		if err := cgroupSpec.LoadAndAssign(&objsCgroup, nil); err != nil {
			log.Fatalf("Error loading cgroup eBPF objects: %v", err)
		}

		defer func() { _ = objsCgroup.Close() }()

		trackPrograms(&objsCgroup)

		setCgroupHierarchy(cgroupFsMagic, compat.taskHelper)
		cGroupCacheInit()

		links = startCgroup(objsCgroupSkb, *useCGroup, compat, links)
		links = startCGroupTrace(objsCgroup, links)

		rd, err := cGroupWatcher(objsCgroup)
		if err != nil {
			log.Printf("Error starting cgroup watcher: %v", err)
		} else {
			defer func() { _ = rd.Close() }()
		}

	// KProbes w/ PID tracking
	case *useKProbes:
		cgroupFsMagic, err := getCgroupFsMagic()
		if err != nil {
			log.Printf("Unable to identify cgroup fs magic: %v", err)
		}

		kprobeSpec := loadAndPatchSpec("KProbe", loadKprobe, cgroupFsMagic)
		shrinkUnusedMaps(kprobeSpec, "flow_tunnel") // sockets, not packets

		var objsKprobe kprobeObjects
		if err := kprobeSpec.LoadAndAssign(&objsKprobe, nil); err != nil {
			log.Fatalf("Error loading KProbe eBPF objects: %v", err)
		}

		defer func() { _ = objsKprobe.Close() }()

		trackPrograms(&objsKprobe)

		pktCount = objsKprobe.PktCount
		l7Map = objsKprobe.FlowAppProto
		totalCount = objsKprobe.TotalCount
		flowFirstMap = objsKprobe.FlowFirst
		flowRTTMap = objsKprobe.FlowRtt
		flowDNSMap = objsKprobe.FlowDns
		dnsEvents = objsKprobe.DnsEvents
		connFailMap = objsKprobe.ConnFail
		helloFollowed = false // no hello_cont: hellos come from one buffer
		flowRoleMap = objsKprobe.FlowRole
		flowConnectMap = objsKprobe.FlowConnect

		cgroupSpec := loadAndPatchSpec("cgroup", loadCgroup, cgroupFsMagic)

		var objsCgroup cgroupObjects
		if err := cgroupSpec.LoadAndAssign(&objsCgroup, nil); err != nil {
			log.Fatalf("Error loading cgroup eBPF objects: %v", err)
		}

		defer func() { _ = objsCgroup.Close() }()

		trackPrograms(&objsCgroup)

		setCgroupHierarchy(cgroupFsMagic, true)
		cGroupCacheInit()

		links = startKProbes(kprobeHooks(&objsKprobe), links)
		links = startRetransmits(objsKprobe.TcpRetransmitSkb, links)
		links = startConnFail(objsKprobe.InetSockSetState, links)
		links = startCGroupTrace(objsCgroup, links)

		rd, err := cGroupWatcher(objsCgroup)
		if err != nil {
			log.Printf("Error starting cgroup watcher: %v", err)
		} else {
			defer func() { _ = rd.Close() }()
		}

	// XDP
	case *useXDP:
		ifaces := lookupIfaces(*ifname)

		xdpSpec := loadAndPatchSpec("XDP", loadXdp, 0)
		shrinkUnusedMaps(xdpSpec, "flow_rtt") // no socket under XDP

		var objsXDP xdpObjects
		if err := loadPacketObjects("XDP", xdpSpec, &objsXDP); err != nil {
			log.Fatalf("Error loading XDP eBPF objects: %v", err)
		}

		defer func() { _ = objsXDP.Close() }()

		trackPrograms(&objsXDP)

		pktCount = objsXDP.PktCount
		l7Map = objsXDP.FlowAppProto
		totalCount = objsXDP.TotalCount
		flowFirstMap = objsXDP.FlowFirst
		flowDNSMap = objsXDP.FlowDns
		flowTunnelMap = objsXDP.FlowTunnel
		dnsEvents = objsXDP.DnsEvents

		setIfaceNames(ifaces)
		links = startXDP(objsXDP, ifaces, links)

	// TC (default)
	default:
		ifaces := lookupIfaces(*ifname)

		tcSpec := loadAndPatchSpec("TC", loadTc, 0)

		var objsTC tcObjects
		if err := loadPacketObjects("TC", tcSpec, &objsTC); err != nil {
			log.Fatalf("Error loading TC eBPF objects: %v", err)
		}

		defer func() { _ = objsTC.Close() }()

		trackPrograms(&objsTC)

		pktCount = objsTC.PktCount
		l7Map = objsTC.FlowAppProto
		totalCount = objsTC.TotalCount
		flowFirstMap = objsTC.FlowFirst
		flowRTTMap = objsTC.FlowRtt
		flowDNSMap = objsTC.FlowDns
		flowTunnelMap = objsTC.FlowTunnel
		dnsEvents = objsTC.DnsEvents

		setIfaceNames(ifaces)
		enableTCCgroups()

		links = startTC(objsTC, ifaces, links)
	}

	natLinks, closeNAT := startNAT()
	links = append(links, natLinks...)

	defer closeNAT()

	defer startResolver(dnsEvents)()

	// Before the objects' Close defers run: their programs must be open.
	defer logProgStats()

	c1, cancel := context.WithCancel(context.Background())
	defer cancel()

	startTime := time.Now()

	// Deferred after the objects' Close: runs first, draining scrapes.
	defer serveMetrics(metricsLn, pktCount, l7Map, totalCount, startTime)()

	if *enableTUI {
		drawTUI(pktCount, l7Map, totalCount, startTime)

		return 0
	}

	exceeded, err := runCLI(c1, cancel, pktCount, l7Map, totalCount, startTime)
	if err != nil {
		log.Printf("Error reading eBPF map: %v", err)

		return 1
	}

	if exceeded {
		return exitThresholdExceeded
	}

	return 0
}

// kprobeHooks lists the KProbes-mode programs and the kernel functions they
// attach to.
func kprobeHooks(objs *kprobeObjects) []kprobeHook {
	return []kprobeHook{
		{kprobe: "tcp_sendmsg", prog: objs.TcpSendmsg},
		{kprobe: "tcp_sendmsg", prog: objs.TcpSendmsgRet, ret: true},
		// sendfile/splice before 6.5; the same return probe counts it.
		{kprobe: "tcp_sendpage", prog: objs.TcpSendpage, optional: true},
		{kprobe: "tcp_sendpage", prog: objs.TcpSendmsgRet, ret: true, optional: true},
		{kprobe: "tcp_cleanup_rbuf", prog: objs.TcpCleanupRbuf},
		{kprobe: "ip_send_skb", prog: objs.IpSendSkb},
		{kprobe: "ip6_send_skb", prog: objs.Ip6SendSkb},
		{kprobe: "skb_consume_udp", prog: objs.SkbConsumeUdp},
		{kprobe: "icmp_rcv", prog: objs.IcmpRcv},
		{kprobe: "icmpv6_rcv", prog: objs.Icmpv6Rcv},
		{kprobe: "ip_local_out", prog: objs.IpLocalOut},
		{kprobe: "ip6_local_out", prog: objs.Ip6LocalOut},
		{kprobe: "ip_output", prog: objs.IpOutput},
		{kprobe: "ip6_output", prog: objs.Ip6Output},
		{kprobe: "ip_rcv", prog: objs.IpRcv},
		{kprobe: "ipv6_rcv", prog: objs.Ipv6Rcv},
	}
}

// warnOnMultipleCaptureModes logs when more than one capture-mode flag was
// passed. The mode switch silently takes the first match in precedence order
// rather than erroring, so without this the extra flags vanish unremarked.
func warnOnMultipleCaptureModes() {
	captureModes := 0

	if *useDrops {
		captureModes++
	}

	if *useCGroup != "" {
		captureModes++
	}

	if *useKProbes {
		captureModes++
	}

	if *useXDP {
		captureModes++
	}

	if captureModes > 1 {
		log.Printf("Warning: multiple capture modes specified; precedence is --drops > --cgroup > --kprobes > --xdp > TC (default)")
	}
}

// lookupIfaces resolves the comma-separated --iface list. Every attachment
// shares one set of maps, so multi-interface capture needs nothing beyond
// attaching the same program to each interface.
func lookupIfaces(names string) []*net.Interface {
	list := splitIfaceNames(names)
	ifaces := make([]*net.Interface, 0, len(list))

	for _, name := range list {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			log.Fatalf("Error getting interface %q: %v", name, err)
		}

		ifaces = append(ifaces, iface)
	}

	if len(ifaces) == 0 {
		log.Fatalf("Error: no interface given in --iface %q", names)
	}

	return ifaces
}

// ifaceNames names the TC/XDP interfaces by index; nil in other modes. There
// the key's netns slot carries the interface index (see statkey in
// bpf/counter_common.h), which addStats turns into statEntry.Iface.
var ifaceNames map[uint32]string

// tcCgroups is set when TC egress rows carry a resolvable cgroup id: the BPF
// side tags them with bpf_skb_cgroup_id, which names a cgroup v2 cgroup, so
// a v1-only host has nothing to resolve it against.
var tcCgroups bool

// enableTCCgroups readies the cgroup path cache for TC egress rows. There is
// no cgroup_mkdir watcher in TC mode: a miss triggers a (debounced) walk.
func enableTCCgroups() {
	magic, err := getCgroupFsMagic()
	if err != nil || magic != Cgroup2FsMagic {
		return
	}

	setCgroupHierarchy(magic, false)
	cGroupCacheInit()

	tcCgroups = true
}

func setIfaceNames(ifaces []*net.Interface) {
	ifaceNames = make(map[uint32]string, len(ifaces))
	for _, i := range ifaces {
		ifaceNames[uint32(i.Index)] = i.Name //nolint:gosec // kernel ifindex is a positive int32
	}
}

// ifaceName names the interface with index idx, falling back to the number.
func ifaceName(idx uint32) string {
	if n, ok := ifaceNames[idx]; ok {
		return n
	}

	return strconv.FormatUint(uint64(idx), 10)
}

// splitIfaceNames splits the --iface list, dropping blanks and duplicates: the
// kernel refuses a second attach of the same program to the same hook, so a
// repeated name would otherwise abort the run with "file exists".
func splitIfaceNames(names string) []string {
	var out []string

	for name := range strings.SplitSeq(names, ",") {
		if name = strings.TrimSpace(name); name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}

	return out
}

// runCLI waits for the capture window to close (timeout or signal), then reads
// the counters once and renders them — or, with --interval, renders a delta
// report every interval until then. Split out of run so that run stays a
// mode-selection switch and neither function trips the complexity limit.
//
// The bool reports whether an --exit-over* threshold was tripped; it is
// always false when those flags are unset or the output is not aggregated.
func runCLI(ctx context.Context, cancel context.CancelFunc,
	pktCount, l7Map, totalCount *ebpf.Map, startTime time.Time,
) (bool, error) {
	signalCh := make(chan os.Signal, 1)

	signal.Notify(signalCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signalCh)

	go func() {
		s := <-signalCh
		_, _ = fmt.Fprintf(os.Stderr, "Received %v signal, trying to exit...\n", s)

		cancel()
	}()

	if *timeout > 0 {
		log.Printf("Listening for %v before exiting", durafmt.Parse(*timeout))

		go func() {
			time.Sleep(*timeout)
			cancel()
		}()
	}

	if *interval > 0 {
		return runInterval(ctx, pktCount, l7Map, totalCount, startTime)
	}

	<-ctx.Done()

	// Totals-only: the BPF programs never populated pkt_count, so skip the
	// per-flow read entirely. This is the O(possible CPUs) path, and the only
	// one whose byte count survives LRU eviction under flow churn.
	if aggregateTotalsOnly() {
		total, err := readTotals(totalCount, startTime)
		if err != nil {
			return false, err
		}

		return emitAggregate([]aggEntry{total}), nil
	}

	m, err := readFlows(pktCount, l7Map, totalCount, startTime, bitrateSort)
	if err != nil {
		return false, err
	}

	m = filterRows(m, flowFilter)

	switch {
	case *aggregate:
		return emitAggregate(aggregateStats(m, aggregateKeyFn, runDuration(startTime))), nil
	case *jsonOutput:
		outputJSON(topRows(m, *topN))
	default:
		fmt.Print(outputPlain(topRows(m, *topN), processInfoMode()))
	}

	return false, nil
}

// readFlows reads and sorts the per-flow rows and warns on stderr when the
// eviction-proof total shows that pkt_count lost flows to LRU eviction.
//
// The total is read *before* the flows: traffic keeps flowing while we read,
// so the flow sum can only come out higher than the earlier total, never
// lower. That ordering means ongoing traffic cannot fake a loss warning.
func readFlows(pktCount, l7Map, totalCount *ebpf.Map, startTime time.Time,
	sortFunc func([]statEntry),
) ([]statEntry, error) {
	total, totalErr := readTotals(totalCount, startTime)

	m, err := processMap(pktCount, l7Map, startTime, sortFunc, nil)
	if err != nil {
		// LRU per-CPU iteration can abort under churn; anything else is fatal.
		if !errors.Is(err, ebpf.ErrIterationAborted) {
			return nil, err
		}

		_, _ = fmt.Fprint(os.Stderr, "Iteration aborted while reading eBPF map, output may be incomplete\n")
	}

	if totalErr == nil {
		warnUnattributed(total.Bytes, m)
	}

	warnHalfOpen(m)

	return m, nil
}

// warnUnattributed prints the LRU-loss warning on stderr when the
// eviction-proof total shows pkt_count lost flows. rows must be the
// cumulative, unfiltered per-flow rows read after total.
func warnUnattributed(total uint64, rows []statEntry) {
	if share := unattributedShare(total, rows); share > lossWarnShare {
		_, _ = fmt.Fprintf(os.Stderr,
			"Warning: %.1f%% of bytes are not attributed to any flow (LRU eviction); raise --max-entries\n",
			percent*share)
	}
}

// percent scales a [0,1] share for display.
const percent = 100

// runInterval prints one report per --interval tick until ctx ends, each
// covering only the traffic since the previous tick. The BPF counters are
// cumulative and never reset (resetting would race with the programs), so
// deltas are taken in userspace against the previous snapshot.
//
// A partial final interval is still reported when the run ends (see
// skipFinalInterval for the one exception). When a threshold trips, the run
// stops right after that report.
func runInterval(ctx context.Context, pktCount, l7Map, totalCount *ebpf.Map, startTime time.Time) (bool, error) {
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	var (
		prevFlows = make(map[flowID]flowCounters)
		prevTotal aggEntry
	)

	last := startTime
	reported := false

	for {
		done := false

		select {
		case <-ticker.C:
		case <-ctx.Done():
			done = true
		}

		now := time.Now()
		elapsed := now.Sub(last)
		dur := max(elapsed.Seconds(), minDuration)
		last = now

		if skipFinalInterval(done, reported, elapsed, *interval) {
			return false, nil
		}

		reported = true

		// Plain reports get a header; JSON rows carry the same time in a
		// "time" field, keeping each line a bare array as before.
		now = now.Truncate(time.Second)
		if !*jsonOutput {
			fmt.Printf("--- %s ---\n", now.Format(time.RFC3339))
		}

		var exceeded bool

		if aggregateTotalsOnly() {
			total, err := readTotals(totalCount, startTime)
			if err != nil {
				return false, err
			}

			delta := aggEntry{Bytes: total.Bytes - prevTotal.Bytes, Packets: total.Packets - prevTotal.Packets, Time: now}
			prevTotal = total

			delta.setRates(dur)

			exceeded = emitAggregate([]aggEntry{delta})
		} else {
			// Totals first, as in readFlows, so traffic during the read
			// cannot fake a loss.
			total, totalErr := readTotals(totalCount, startTime)

			m, err := processMap(pktCount, l7Map, startTime, func([]statEntry) {}, nil)

			partial := errors.Is(err, ebpf.ErrIterationAborted)
			if err != nil && !partial {
				return false, err
			}

			// Before flowDeltas, which rewrites m in place: the check needs
			// cumulative counters to compare with the cumulative total.
			if totalErr == nil && !partial {
				warnUnattributed(total.Bytes, m)
			}

			m = flowDeltas(m, &prevFlows, dur, partial)

			// On the interval's rows only, so an old scan is not re-reported
			// every tick; flags are cumulative, which is what isHalfOpen needs.
			// Before the filter, as in readFlows and the TUI.
			warnHalfOpen(m)

			m = filterRows(m, flowFilter)
			bitrateSort(m)

			for i := range m {
				m[i].Time = now
			}

			switch {
			case *aggregate:
				agg := aggregateStats(m, aggregateKeyFn, dur)
				for i := range agg {
					agg[i].Time = now
				}

				exceeded = emitAggregate(agg)
			case *jsonOutput:
				outputJSON(topRows(m, *topN))
			default:
				fmt.Print(outputPlain(topRows(m, *topN), processInfoMode()))
			}
		}

		if exceeded || done {
			return exceeded, nil
		}
	}
}

// skipFinalInterval reports whether the closing report of an --interval run
// should be dropped: only when it is a sliver (under half an interval) *and*
// an earlier report exists. When the timeout lands right after a tick, a
// millisecond window extrapolates one packet to ~1000 pps and could trip
// --exit-over-pps on noise; but when the whole run is shorter than half an
// interval, that window is the only measurement and must be reported and
// checked, or the run would print nothing and exit 0.
func skipFinalInterval(done, reported bool, elapsed, interval time.Duration) bool {
	return done && reported && elapsed < interval/2
}

// emitAggregate renders aggregate rows in whichever format was requested and
// reports whether any of them tripped an --exit-over* threshold. Thresholds
// are checked against every row before --top trims the output, so a group
// that is cut from the display still trips the alarm. Output always happens
// first, so a script can log the measured figure and branch on the exit code
// from the same run.
func emitAggregate(agg []aggEntry) bool {
	exceeded := (*exitOver != "" && exceedsRate(agg, exitOverBps, aggBitrate)) ||
		(*exitOverPPS != "" && exceedsRate(agg, exitOverPPSVal, aggPPS))

	agg = topRows(agg, *topN)

	if *jsonOutput {
		outputJSON(agg)
	} else {
		fmt.Print(outputAggPlain(agg))
	}

	return exceeded
}

// loadAndPatchSpec loads name's BPF CollectionSpec and applies every runtime
// patch we might want (cgrpfs_magic, MaxEntries on pkt_count/sock_info,
// arp_enabled). Each individual applyX is a no-op when the spec doesn't
// expose the corresponding variable or map, so calling all three regardless
// of mode is safe and removes the per-branch bookkeeping previously inlined
// in main(). On any load error this fatals — load failures are unrecoverable.
func loadAndPatchSpec(name string, loader func() (*ebpf.CollectionSpec, error),
	cgroupFsMagic uint64,
) *ebpf.CollectionSpec {
	spec, err := loader()
	if err != nil {
		log.Fatalf("Error loading %s eBPF spec: %v", name, err)
	}

	if err := applyCgrpfsMagic(spec, cgroupFsMagic); err != nil {
		log.Printf("Unable to set cgrpfs_magic on %s spec: %v", name, err)
	}

	applyMaxEntries(spec)
	applyArpEnabled(spec)
	applyAggregateOnly(spec)
	applyFlowFilter(spec)
	applyMarkFilter(spec)
	applyResolve(spec)
	applyTLS(spec)

	return spec
}

// applyTLS turns on the ServerHello copy (tls_enabled) for --tls.
func applyTLS(spec *ebpf.CollectionSpec) {
	if !tlsInfoOn {
		return
	}

	if v, ok := spec.Variables["tls_enabled"]; ok && v != nil {
		if err := v.Set(uint8(1)); err != nil {
			log.Printf("Warning: --tls disabled: %v", err)
		}
	}
}

// applyResolve turns on the DNS answer copy (resolve_enabled) for --resolve.
func applyResolve(spec *ebpf.CollectionSpec) {
	if !resolving {
		return
	}

	if v, ok := spec.Variables["resolve_enabled"]; ok && v != nil {
		if err := v.Set(uint8(1)); err != nil {
			log.Printf("Warning: --resolve disabled: %v", err)
		}
	}
}

// shrinkUnusedMaps cuts maps a program declares (via the shared header) but
// never writes to one entry: LRU hashes preallocate, so each would otherwise
// cost its full MAX_ENTRIES of kernel memory for nothing.
func shrinkUnusedMaps(spec *ebpf.CollectionSpec, names ...string) {
	for _, name := range names {
		if m, ok := spec.Maps[name]; ok && m != nil {
			m.MaxEntries = 1
		}
	}
}

// applyCgrpfsMagic rewrites the BPF-side `cgrpfs_magic` global constant on a
// CollectionSpec before it is loaded into the kernel. The BPF programs use
// this value at runtime to pick between cgroup v1 and v2 code paths; because
// it is a load-time constant, the verifier dead-code-eliminates the
// unreached branch and the per-packet cost of a config map lookup vanishes.
//
// Specs that do not expose this variable (e.g. tc/xdp objects compiled
// without the cgroup helpers) are silently skipped.
func applyCgrpfsMagic(spec *ebpf.CollectionSpec, magic uint64) error {
	v, ok := spec.Variables["cgrpfs_magic"]
	if !ok || v == nil {
		return nil
	}

	return v.Set(magic)
}

// applyMaxEntries patches MaxEntries on every BPF map whose capacity should
// scale with the --max-entries flag. A zero value leaves the compile-time
// MAX_ENTRIES default in place. Maps not present in this spec are silently
// skipped, so calling this on any of our specs is safe.
//
// Patched maps:
//   - pkt_count: shared per-CPU LRU hash holding per-flow counters.
//   - sock_info: cookie→PID/comm map in cgroup_skb mode; must scale with
//     pkt_count or large --max-entries silently degrades to 131072 sockets.
//   - flow_app_proto, flow_rtt, flow_dns, nat_xlat: per-5-tuple annotations
//     of pkt_count rows. dns_pending holds only in-flight queries and keeps
//     its fixed size.
func applyMaxEntries(spec *ebpf.CollectionSpec) {
	if *maxEntries == 0 {
		return
	}

	for _, name := range [...]string{"pkt_count", "sock_info", "flow_app_proto", "flow_rtt", "flow_dns", "nat_xlat", "conn_fail", "flow_first", "flow_role", "flow_connect", "flow_tunnel"} {
		if m, ok := spec.Maps[name]; ok && m != nil {
			m.MaxEntries = uint32(*maxEntries) //nolint:gosec // bounded to MaxUint32 in parseFlags
		}
	}
}

// aggregateTotalsOnly reports whether this run wants only the grand total.
// --aggregate-by is deliberately excluded: grouping by cgroup/pid/comm needs
// the per-flow rows, so it cannot use the BPF-side counter and must fall back
// to summing pkt_count in userspace. Filters do not exclude it: the BPF
// filter runs before the total_count bump, so the total is already filtered.
func aggregateTotalsOnly() bool {
	return *aggregate && aggregateKeyFn == nil
}

// applyFlowFilter copies the --host/--port/--proto filter into the BPF-side
// load-time constants, so filtered-out traffic is dropped before it touches
// total_count, pkt_count or flow_app_proto. Specs without the variables (the
// cgroup_mkdir tracer) are skipped; a failed Set on a spec that has them is
// fatal, because counting unfiltered traffic would silently mislabel output.
func applyFlowFilter(spec *ebpf.CollectionSpec) {
	f := flowFilterCfg
	if f == nil {
		return
	}

	if _, ok := spec.Variables["filter_enabled"]; !ok {
		return
	}

	set := func(name string, value any) {
		v, ok := spec.Variables[name]
		if !ok || v == nil {
			log.Fatalf("Error: BPF spec lacks filter variable %q", name)
		}

		if err := v.Set(value); err != nil {
			log.Fatalf("Error setting BPF filter variable %q: %v", name, err)
		}
	}

	set("filter_enabled", uint8(1))

	if f.prefixes != nil {
		set("filter_nets_cnt", uint32(len(f.prefixes))) //nolint:gosec // capped at filterMaxNets
		set("filter_nets", f.bpfNets())
	}

	if f.ports != nil {
		set("filter_ports_on", uint8(1))
		set("filter_ports", f.bpfPorts())
	}

	if f.protos != nil {
		set("filter_protos_on", uint8(1))
		set("filter_protos", f.bpfProtos())
	}

	if f.netns != nil {
		set("filter_netns_cnt", uint32(len(f.netns))) //nolint:gosec // capped at filterMaxNetns
		set("filter_netns", f.bpfNetns())
	}
}

// applyMarkFilter copies --mark into the BPF filter_mark constants. Specs
// without them (the cgroup_mkdir tracer) are skipped; a failed Set is fatal
// for the same reason as in applyFlowFilter.
func applyMarkFilter(spec *ebpf.CollectionSpec) {
	if markMask == 0 {
		return
	}

	for name, value := range map[string]uint32{"filter_mark": markValue, "filter_mark_mask": markMask} {
		v, ok := spec.Variables[name]
		if !ok || v == nil {
			return
		}

		if err := v.Set(value); err != nil {
			log.Fatalf("Error setting BPF variable %q: %v", name, err)
		}
	}
}

// applyAggregateOnly patches the BPF-side aggregate_only toggle. When set, the
// verifier folds away every per-flow write — the pkt_count hash update and the
// L7 sniffer — leaving only the total_count bump, which is both cheaper per
// packet and immune to LRU eviction. Silently no-ops on specs without the
// variable (e.g. the cgroup_mkdir tracer).
func applyAggregateOnly(spec *ebpf.CollectionSpec) {
	if !aggregateTotalsOnly() {
		return
	}

	v, ok := spec.Variables["aggregate_only"]
	if !ok || v == nil {
		return
	}

	_ = v.Set(uint8(1))
}

// applyArpEnabled patches the BPF-side arp_enabled toggle. Only meaningful for
// specs that link counter_common.h (tc, xdp); silently no-ops elsewhere.
func applyArpEnabled(spec *ebpf.CollectionSpec) {
	if !*noARP {
		return
	}

	v, ok := spec.Variables["arp_enabled"]
	if !ok || v == nil {
		return
	}

	_ = v.Set(uint8(0))
}
