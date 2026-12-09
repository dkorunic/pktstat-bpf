// @license
// Copyright (C) 2025  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	batchSize   = 4096
	minDuration = 1e-9 // bitrate divide-by-zero floor

	// initialStatsHint caps the no-buf allocation so low-traffic systems don't reserve ~16 MB.
	initialStatsHint = 4096
)

// errNoTotalCount is returned when a capture mode did not load a total_count
// map. Unreachable today — all four counter programs declare it — but a future
// capture mode could omit it, and a nil map would otherwise panic.
var errNoTotalCount = errors.New("total_count map is unavailable in this capture mode")

type batchBuffers struct {
	keys   []tcStatkey
	values []tcStatvalue
}

var (
	haveBatchMapSupport      bool
	mapMaxEntries            uint32
	possibleCPUs             int
	checkBatchMapSupportOnce sync.Once
	possibleCPUsOnce         sync.Once

	batchPool sync.Pool

	// netnsNames names namespaces for addStats; refreshed per listMap call.
	netnsNames map[uint32]string

	// Per-flow annotation maps, set by run for the modes that write them
	// (nil otherwise), and their per-read snapshots. flow_app_proto is
	// passed to listMap instead, for historical reasons.
	flowRTTMap, flowDNSMap, natMap, connFailMap, flowFirstMap, flowRoleMap, flowConnectMap, flowTunnelMap *ebpf.Map

	appProtoSnap flowSnapshot[tcFlowkey, uint8]
	rttSnap      flowSnapshot[tcFlowkey, uint32]
	dnsSnap      flowSnapshot[tcFlowkey, tcDnsinfo]
	natSnap      flowSnapshot[natFlowkey, natNatval]
	connFailSnap flowSnapshot[tcFlowkey, kprobeConnfail]
	firstSnap    flowSnapshot[tcStatkey, uint32]
	roleSnap     flowSnapshot[tcFlowkey, uint8]
	connectSnap  flowSnapshot[tcFlowkey, uint32]
	tunnelSnap   flowSnapshot[tcFlowkey, tcTunnelinfo]

	// clockNow is the instant of the current listMap read; see flowClock.
	clockNow flowClock

	// connFailHit collects the conn_fail keys a counted row claimed, so
	// appendConnFails adds rows only for the rest.
	connFailHit = map[tcFlowkey]struct{}{}

	// listMapMu serializes listMap: it fills the package-level snapshots
	// above, and the TUI or CLI reader can race a --metrics scrape.
	listMapMu sync.Mutex

	// commIntern dedupes comm strings; never pruned, bounded by distinct names seen.
	commIntern   = make(map[[16]int8]string)
	commInternMu sync.Mutex
)

// internComm returns a single shared string for each distinct [16]int8 comm
// blob, materialising the string on first sight and reusing it thereafter.
// addStats is the only caller and runs on the listMap goroutine, so the mutex
// is uncontended in practice; we still hold it to be safe against future use.
func internComm(bs [16]int8) string {
	commInternMu.Lock()
	defer commInternMu.Unlock()

	if s, ok := commIntern[bs]; ok {
		return s
	}

	s := safeText(bsliceToString(bs[:]))
	commIntern[bs] = s

	return s
}

// resolvePossibleCPUs initialises possibleCPUs exactly once. It lives outside
// listMap's sync.Once because a totals-only run (--aggregate) never reads
// pkt_count and so never enters that function, yet still needs the per-CPU
// slot count to size the total_count lookup buffer.
func resolvePossibleCPUs() int {
	possibleCPUsOnce.Do(func() {
		cpus, err := ebpf.PossibleCPU()
		if err != nil || cpus < 1 {
			cpus = 1
		}

		possibleCPUs = cpus
	})

	return possibleCPUs
}

// runDuration returns the elapsed capture time in seconds, floored so that
// bitrate division can never blow up on a sub-nanosecond run.
func runDuration(start time.Time) float64 {
	dur := time.Since(start).Seconds()
	if dur < minDuration {
		dur = minDuration
	}

	return dur
}

// readTotals reads the BPF-side grand totals from the total_count per-CPU
// array. Unlike pkt_count this map is an ARRAY and cannot evict, so the byte
// count it returns is exact even when flow churn is pushing entries out of
// the per-flow LRU hash — which is precisely the high-traffic case a
// bandwidth threshold check exists to catch.
//
// Flows is deliberately left nil: a totals-only run never materialises the
// per-flow rows, so the flow count is unknown rather than zero.
func readTotals(m *ebpf.Map, start time.Time) (aggEntry, error) {
	if m == nil {
		return aggEntry{}, errNoTotalCount
	}

	// PERCPU_ARRAY: one slot per possible CPU, summed exactly like pkt_count.
	vals := make([]tcStatvalue, resolvePossibleCPUs())
	if err := m.Lookup(uint32(0), &vals); err != nil {
		return aggEntry{}, err
	}

	sum := sumPerCPUValue(vals)

	total := aggEntry{
		Key:     "",  // grand total: no grouping key
		Flows:   nil, // unknown: per-flow rows were never materialised
		Bytes:   sum.Bytes,
		Packets: sum.Packets,
	}
	total.setRates(runDuration(start))

	return total, nil
}

// sumPerCPUValue collapses a per-CPU statvalue vector into a single
// aggregate. The pkt_count map is BPF_MAP_TYPE_LRU_PERCPU_HASH, so every
// lookup returns one slot per possible CPU and we add them together for the
// userspace view.
func sumPerCPUValue(perCPU []tcStatvalue) tcStatvalue {
	var sum tcStatvalue

	for i := range perCPU {
		sum.Packets += perCPU[i].Packets
		sum.Bytes += perCPU[i].Bytes
		sum.TcpFlags |= perCPU[i].TcpFlags
		sum.LastSeen = max(sum.LastSeen, perCPU[i].LastSeen)
		sum.Ipmeta |= perCPU[i].Ipmeta
		sum.TtlMax = max(sum.TtlMax, perCPU[i].TtlMax)

		// 0 = this CPU saw no IP header for the flow, not a TTL of 0.
		if t := perCPU[i].TtlMin; t != 0 && (sum.TtlMin == 0 || t < sum.TtlMin) {
			sum.TtlMin = t
		}
	}

	return sum
}

// checkBatchMapSupport checks whether the given ebpf.Map supports batch lookups.
//
// A batch lookup is supported if the map supports the BPF_MAP_LOOKUP_BATCH
// flag. This flag is only supported on Linux v5.6 and above.
//
// The function performs a batch lookup on the map with a single dummy key and
// per-CPU value buffer to test whether the operation is supported. If the
// map does not support batch lookups, the function returns false. Otherwise,
// it returns true.
func checkBatchMapSupport(m *ebpf.Map) bool {
	keys := make([]tcStatkey, 1)
	values := make([]tcStatvalue, possibleCPUs) // flat: 1 key × possibleCPUs

	var cursor ebpf.MapBatchCursor

	// BatchLookup needs v5.6+.
	_, err := m.BatchLookup(&cursor, keys, values, nil)

	return !errors.Is(err, ebpf.ErrNotSupported)
}

// listMap lists all the entries in the given ebpf.Map, converting the counter
// values into a statEntry slice.
//
// The function uses the start time to calculate the duration of each entry.
//
// The function checks whether the map supports batch lookups and uses the
// optimized listMapBatch or listMapIterate functions accordingly.
//
// listMap is safe to call concurrently.
func listMap(m *ebpf.Map, l7 *ebpf.Map, start time.Time, buf []statEntry) ([]statEntry, error) {
	listMapMu.Lock()
	defer listMapMu.Unlock()

	checkBatchMapSupportOnce.Do(func() {
		// Resolve before allocating per-CPU value buffers.
		resolvePossibleCPUs()

		batchPool = sync.Pool{
			New: func() any {
				return &batchBuffers{
					keys:   make([]tcStatkey, batchSize),
					values: make([]tcStatvalue, batchSize*possibleCPUs),
				}
			},
		}

		haveBatchMapSupport = checkBatchMapSupport(m)
		mapMaxEntries = m.MaxEntries()
	})

	appProtoByFlow := readFlowAppProto(l7)
	netnsNames = readNetnsNames()

	rttSnap.read(flowRTTMap)
	dnsSnap.read(flowDNSMap)
	natSnap.read(natMap)
	connFailSnap.read(connFailMap)
	firstSnap.read(flowFirstMap)
	roleSnap.read(flowRoleMap)
	connectSnap.read(flowConnectMap)
	tunnelSnap.read(flowTunnelMap)
	clear(connFailHit)

	clockNow = readFlowClock()

	var (
		stats []statEntry
		err   error
	)

	if haveBatchMapSupport {
		stats, err = listMapBatch(m, appProtoByFlow, start, buf)
	} else {
		// Iterator fallback; may abort on LRU per-CPU churn.
		stats, err = listMapIterate(m, appProtoByFlow, start, buf)
	}

	stats = appendConnFails(stats)
	inferRoles(stats)

	return stats, err
}

// appendConnFails adds a row for every failed connection no counted flow
// claimed: a refused or timed-out connect sends nothing KProbes counts.
func appendConnFails(stats []statEntry) []statEntry {
	for k, cf := range connFailSnap.m {
		if _, ok := connFailHit[k]; ok {
			continue
		}

		e := statEntry{
			SrcIP:     bytesToAddr(k.Srcip.In6U.U6Addr8),
			DstIP:     bytesToAddr(k.Dstip.In6U.U6Addr8),
			Proto:     protoToString(k.Proto),
			Dir:       dirToString(cf.Dir),
			Netns:     cf.Netns,
			NetnsName: netnsNames[cf.Netns],
			SrcPort:   k.SrcPort,
			DstPort:   k.DstPort,
			ConnFail:  connFailName(cf.Reason),
		}
		nameHosts(&e, k.Proto)

		stats = append(stats, e)
	}

	return stats
}

// nameHosts fills in what is derived from e's addresses alone: --resolve
// names, --netnames ranges and the --community-id hash (proto is the
// row's BPF protocol number; retransmits hash as the TCP flow they are).
func nameHosts(e *statEntry, proto uint8) {
	if resolving {
		e.SrcHost, e.DstHost = hostNames.get(e.SrcIP), hostNames.get(e.DstIP)
	}

	if netNames != nil {
		e.SrcNetName, e.DstNetName = netNames.lookup(e.SrcIP), netNames.lookup(e.DstIP)
	}

	// ARP carries IPs but is no IP flow: Zeek and Suricata give it no ID.
	if withCommunityID && proto != protoARPNum {
		if proto == protoTCPRetx {
			proto = protoTCPNum
		}

		e.CommunityID = communityID(0, e.SrcIP, e.DstIP, proto, e.SrcPort, e.DstPort)
	}
}

// listMapBatch lists all the entries in the given ebpf.Map, converting the
// counter values into a statEntry slice using batch lookups.
//
// The function uses the start time to calculate the duration of each entry.
//
// The function is safe to call concurrently.
//
// listMapBatch is used by listMap when the map supports batch lookups.
func listMapBatch(m *ebpf.Map, appProtoByFlow map[tcFlowkey]uint8, start time.Time, buf []statEntry) ([]statEntry, error) {
	batch := batchPool.Get().(*batchBuffers)
	defer batchPool.Put(batch)

	keys := batch.keys
	values := batch.values // flat: batchSize × possibleCPUs

	dur := runDuration(start)

	var stats []statEntry
	if buf != nil {
		stats = buf[:0]
	} else {
		stats = make([]statEntry, 0, min(mapMaxEntries, initialStatsHint))
	}

	var cursor ebpf.MapBatchCursor

	for {
		c, err := m.BatchLookup(&cursor, keys, values, nil)

		for i := range keys[:c] {
			perCPU := values[i*possibleCPUs : (i+1)*possibleCPUs]
			stats = addStats(stats, keys[i], sumPerCPUValue(perCPU), appProtoByFlow, dur)
		}

		if err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				break
			}

			return stats, err
		}
	}

	return stats, nil
}

// listMapIterate iterates over all the entries in the given ebpf.Map,
// converting the counter values into a statEntry slice.
//
// The function uses the start time to calculate the duration of each entry,
// which is used to compute the bitrate.
//
// Parameters:
//   - m *ebpf.Map: the eBPF map to iterate over
//   - start time.Time: the start time for calculating entry duration
//
// Returns:
//   - []statEntry: a slice of statEntry objects containing the converted map entries
//   - error: an error if any occurred during map iteration, otherwise nil
func listMapIterate(m *ebpf.Map, appProtoByFlow map[tcFlowkey]uint8, start time.Time, buf []statEntry) ([]statEntry, error) {
	var key tcStatkey
	// Per-CPU iterator wants a slice of length PossibleCPU.
	val := make([]tcStatvalue, possibleCPUs)

	dur := runDuration(start)

	var stats []statEntry
	if buf != nil {
		stats = buf[:0]
	} else {
		stats = make([]statEntry, 0, min(mapMaxEntries, initialStatsHint))
	}

	iter := m.Iterate()

	for iter.Next(&key, &val) {
		stats = addStats(stats, key, sumPerCPUValue(val), appProtoByFlow, dur)
	}

	return stats, iter.Err()
}

// addStats takes a slice of statEntry, a tcStatkey, a tcStatvalue,
// and a duration in seconds, and appends a new statEntry to the slice using
// the provided data. The function converts the key SrcIP and DstIP fields to
// netip.Addr objects, and the Comm field to a string. It also calculates the
// bitrate by dividing the number of bytes by the duration.
//
// Parameters:
//   - stats []statEntry: the slice of statEntry objects to which the new entry is appended
//   - key tcStatkey: the tcStatkey object containing the source and
//     destination IP addresses, protocol, and ports, as well as the PID, Comm,
//     and CGroup information
//   - val tcStatvalue: the tcStatvalue object containing the packet
//     and byte counters
//   - dur float64: the duration in seconds
//
// Returns:
//   - []statEntry: the updated slice of statEntry objects
func addStats(stats []statEntry, key tcStatkey, val tcStatvalue, appProtoByFlow map[tcFlowkey]uint8, dur float64) []statEntry {
	fk := statkeyToFlowkey(key)
	rev := reverseFlowkey(fk)
	proto := appProtoByFlow[fk]

	// L7 may be cached on the opposite direction only: the other kprobe hook,
	// or, for a protocol recognised from one side (the MySQL server greeting,
	// the PostgreSQL client startup), a cached UNKNOWN for this direction.
	if proto == appProtoUnknown && (key.Proto == protoTCPNum || key.Proto == protoTCPRetx) {
		proto = appProtoByFlow[rev]
	}

	// --drops: the pid slot carries the drop reason (see bpf/drop.bpf.c).
	pid, reason := key.Pid, ""
	if dropsView {
		pid, reason = 0, dropReasonName(uint32(key.Pid)) //nolint:gosec // reason bits, not a pid
	}

	e := statEntry{
		Proto:     protoToString(key.Proto),
		AppProto:  appProtoToString(proto),
		Dir:       dirToString(key.Dir),
		Reason:    reason,
		Netns:     key.Netns,
		NetnsName: netnsNames[key.Netns],
		SrcPort:   key.SrcPort,
		DstPort:   key.DstPort,
		Bytes:     val.Bytes,
		Packets:   val.Packets,
		Bitrate:   8 * float64(val.Bytes) / dur,
		Pid:       pid,
		Comm:      internComm(key.Comm),
		CGroup:    cgroupPath(key.Cgroupid),
		TCPFlags:  val.TcpFlags,
		TTLMin:    val.TtlMin,
		TTLMax:    val.TtlMax,
		DSCP:      val.Ipmeta & bpfIPMetaDSCP,
		ECN:       ecnName(val.Ipmeta),
		cgroupID:  key.Cgroupid,
	}

	if ifaceNames != nil { // TC/XDP: the netns slot is the interface index
		e.Iface, e.Netns, e.NetnsName = ifaceName(key.Netns), 0, ""
	}

	if key.Proto == protoL2Num {
		e.SrcMAC = macFromKey(key.Srcip.In6U.U6Addr8)
		e.DstMAC = macFromKey(key.Dstip.In6U.U6Addr8)
	} else {
		e.SrcIP = bytesToAddr(key.Srcip.In6U.U6Addr8)
		e.DstIP = bytesToAddr(key.Dstip.In6U.U6Addr8)
	}

	nameHosts(&e, key.Proto)
	clockNow.stamp(&e, firstSnap.m[key], val.LastSeen)

	stats = append(stats, e)

	annotate(&stats[len(stats)-1], fk, rev)

	return stats
}

// annotate joins the per-flow annotation snapshots onto e. Each map is
// written in one orientation only (RTT by whichever side owns a socket, DNS
// client→server, NAT both but replies only via reversal), so every lookup
// falls back to the reverse key.
func annotate(e *statEntry, fk, rev tcFlowkey) {
	if rtt, ok := lookupEither(rttSnap.m, fk, rev); ok {
		e.SRTTUs = rtt
	}

	if us, ok := lookupEither(connectSnap.m, fk, rev); ok {
		e.ConnectUs = us
	}

	if tunnelSnap.m != nil {
		if ti, ok := tunnelSnap.m[fk]; ok {
			setTunnel(e, ti)
		}
	}

	if tlsInfoOn {
		if ti, ok := tlsFlows.lookup(fk, rev); ok {
			e.TLSVersion, e.TLSCipher, e.ALPN = tlsVersionName(ti.Version), tlsCipherName(ti.Cipher), ti.ALPN
		}
	}

	if di, ok := lookupEither(dnsSnap.m, fk, rev); ok && di.Responses > 0 {
		e.DNSResponses, e.DNSErrors = di.Responses, di.Errors
		e.DNSRcode = dnsRcodeName(di.Rcode)

		if di.Matched > 0 {
			e.DNSLatencyUs = di.LatencySumNs / uint64(di.Matched) / uint64(time.Microsecond)
		}
	}

	for _, k := range [...]tcFlowkey{fk, rev} {
		if cf, ok := connFailSnap.m[k]; ok {
			e.ConnFail = connFailName(cf.Reason)
			connFailHit[k] = struct{}{}

			break
		}
	}

	e.Role = flowRole(fk, rev)

	if v, ok := natSnap.m[natFlowkey(fk)]; ok {
		e.NatSrcIP, e.NatDstIP = bytesToAddr(v.Srcip.In6U.U6Addr8), bytesToAddr(v.Dstip.In6U.U6Addr8)
		e.NatSrcPort, e.NatDstPort = v.SrcPort, v.DstPort
	} else if v, ok := natSnap.m[natFlowkey(rev)]; ok {
		// A reply-direction row: the stored translation, reversed.
		e.NatSrcIP, e.NatDstIP = bytesToAddr(v.Dstip.In6U.U6Addr8), bytesToAddr(v.Srcip.In6U.U6Addr8)
		e.NatSrcPort, e.NatDstPort = v.DstPort, v.SrcPort
	}
}

const (
	roleClient = "client"
	roleServer = "server"

	bpfRoleClient = 1 // ROLE_CLIENT in bpf/kprobe.bpf.c
	bpfRoleServer = 2 // ROLE_SERVER

	protoUDPNum = 17
	ianaDynamic = 49152 // IANA dynamic ports start; other OSes' ephemeral range
)

// flowRole names what the source end of flow fk is. flow_role (KProbes)
// is keyed local → remote, so a hit on rev means the source is the remote
// end, of the opposite role. Otherwise, for TCP/UDP: the end on an
// ephemeral port is the client.
func flowRole(fk, rev tcFlowkey) string {
	if r, ok := roleSnap.m[fk]; ok {
		return bpfRoleName(r, false)
	}

	if r, ok := roleSnap.m[rev]; ok {
		return bpfRoleName(r, true)
	}

	if fk.Proto != protoTCPNum && fk.Proto != protoUDPNum {
		return ""
	}

	switch src, dst := ephemeralPort(fk.SrcPort), ephemeralPort(fk.DstPort); {
	case src && !dst:
		return roleClient
	case dst && !src:
		return roleServer
	}

	return ""
}

func bpfRoleName(r uint8, flip bool) string {
	if r != bpfRoleClient && r != bpfRoleServer {
		return ""
	}

	if (r == bpfRoleClient) != flip {
		return roleClient
	}

	return roleServer
}

// inferRoles settles the TCP/UDP rows flowRole left open by fan-in: a
// listening endpoint recurs across flows, a client's ephemeral one does
// not. It matters where the ephemeral range spans nearly every port
// (1024-65535 is common), so the port test cannot tell the ends apart.
// ponytail: one-connection pairs stay unknown; a long capture fixes most.
func inferRoles(stats []statEntry) {
	ports := func(e *statEntry) bool {
		return e.Proto == protoTCP || e.Proto == protoUDP || e.Proto == protoRetx
	}

	seen := make(map[netip.AddrPort]int)

	for i := range stats {
		if e := &stats[i]; ports(e) {
			seen[netip.AddrPortFrom(e.SrcIP, e.SrcPort)]++
			seen[netip.AddrPortFrom(e.DstIP, e.DstPort)]++
		}
	}

	for i := range stats {
		e := &stats[i]
		if e.Role != "" || !ports(e) {
			continue
		}

		switch src, dst := seen[netip.AddrPortFrom(e.SrcIP, e.SrcPort)], seen[netip.AddrPortFrom(e.DstIP, e.DstPort)]; {
		case src > dst:
			e.Role = roleServer
		case dst > src:
			e.Role = roleClient
		}
	}
}

// ephemeralPort reports whether p is in this host's ephemeral range
// (ip_local_port_range), or IANA's dynamic range, which other OSes use.
// ponytail: one host's range stands in for every peer's; a peer on a custom range is misread.
func ephemeralPort(p uint16) bool {
	lo, hi := localPortRange()

	return p >= lo && p <= hi || p >= ianaDynamic
}

var localPortRange = sync.OnceValues(func() (uint16, uint16) {
	const defLo, defHi = 32768, 60999 // the kernel default

	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return defLo, defHi
	}

	var lo, hi uint16

	_, err = fmt.Sscan(string(b), &lo, &hi)
	if err != nil || lo == 0 || lo > hi {
		return defLo, defHi
	}

	return lo, hi
})

// flowClock pairs CLOCK_MONOTONIC, the clock of bpf_ktime_get_ns, with the
// wall clock at one instant, to turn the kernel's per-flow seconds
// (statvalue.last_seen, flow_first) into times. Zero when unreadable.
type flowClock struct {
	wall time.Time
	mono time.Duration
}

func readFlowClock() flowClock {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return flowClock{}
	}

	return flowClock{wall: time.Now(), mono: time.Duration(ts.Nano())}
}

// stamp sets e's FirstSeen/LastSeen, IdleSec and FlowBitrate from the
// monotonic seconds first and last (0 = unknown). A time ahead of the clock
// (a flow counted after the clock was read) counts as now.
func (c flowClock) stamp(e *statEntry, first, last uint32) {
	if c.mono == 0 || last == 0 {
		return
	}

	at := func(sec uint32) time.Time {
		ago := max(c.mono-time.Duration(sec)*time.Second, 0)

		return c.wall.Add(-ago).Truncate(time.Second)
	}

	e.LastSeen = at(last)
	e.IdleSec = uint32(max(c.mono/time.Second-time.Duration(last), 0)) //nolint:gosec // bounded by uint32 seconds

	if first == 0 || first > last {
		return
	}

	e.FirstSeen = at(first)
	e.FlowBitrate = bitsPerByte * float64(e.Bytes) / float64(max(last-first, 1))
}

// lookupEither returns m[fk], else m[rev].
func lookupEither[V any](m map[tcFlowkey]V, fk, rev tcFlowkey) (V, bool) { //nolint:ireturn // V is a concrete map value type
	if v, ok := m[fk]; ok {
		return v, true
	}

	v, ok := m[rev]

	return v, ok
}

// reverseFlowkey swaps the two ends of fk.
func reverseFlowkey(fk tcFlowkey) tcFlowkey {
	return tcFlowkey{Srcip: fk.Dstip, Dstip: fk.Srcip, SrcPort: fk.DstPort, DstPort: fk.SrcPort, Proto: fk.Proto}
}

// readFlowAppProto loads the entire flow_app_proto map into a Go map keyed
// by the canonical tcFlowkey type. Returns nil when m is nil; on iteration
// abort, returns whatever was read before the abort (callers treat a partial
// or empty map the same — affected entries get AppProto = "" / unknown).
func readFlowAppProto(m *ebpf.Map) map[tcFlowkey]uint8 {
	return appProtoSnap.read(m)
}

// flowSnapshot holds one read of a flow-keyed annotation map, plus the batch
// buffers, all reused across reads (callers hold listMapMu).
type flowSnapshot[K comparable, V any] struct {
	m      map[K]V
	keys   []K
	values []V
}

// read replaces the snapshot with m's contents; with a nil m (a mode that
// does not write this map) the snapshot is nil and every lookup misses.
func (s *flowSnapshot[K, V]) read(m *ebpf.Map) map[K]V {
	if m == nil {
		s.m = nil

		return nil
	}

	if s.m == nil {
		s.m = make(map[K]V)
	} else {
		clear(s.m)
	}

	if haveBatchMapSupport {
		if s.keys == nil {
			s.keys, s.values = make([]K, batchSize), make([]V, batchSize)
		}

		readFlowMapBatch(m, s.m, s.keys, s.values)
	} else {
		readFlowMapIter(m, s.m)
	}

	return s.m
}

// readFlowMapBatch copies a flowkey-keyed map into out with batch lookups,
// using keys/values as the batch buffers. Errors are logged, never fatal:
// a partial read only leaves some rows without the annotation.
func readFlowMapBatch[K comparable, V any](m *ebpf.Map, out map[K]V, keys []K, values []V) {
	var cursor ebpf.MapBatchCursor

	for {
		c, err := m.BatchLookup(&cursor, keys, values, nil)

		for i := range keys[:c] {
			out[keys[i]] = values[i]
		}

		if err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) && !errors.Is(err, ebpf.ErrIterationAborted) {
				log.Printf("%s map: unexpected batch error: %v", m.String(), err)
			}

			return
		}
	}
}

// readFlowMapIter is readFlowMapBatch for kernels without batch lookups.
func readFlowMapIter[K comparable, V any](m *ebpf.Map, out map[K]V) {
	var (
		k K
		v V
	)

	iter := m.Iterate()
	for iter.Next(&k, &v) {
		out[k] = v
	}

	if err := iter.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		log.Printf("%s map: unexpected iteration error: %v", m.String(), err)
	}
}

// protoTCPRetx is the synthetic BPF retx proto; retx rows share IPPROTO_TCP in flow_app_proto.
const (
	protoTCPRetx uint8 = 253
	protoTCPNum  uint8 = 6
	protoL2Num   uint8 = 252 // PROTO_L2_FAKE: MACs in the address slots
	protoARPNum  uint8 = 254 // PROTO_ARP_FAKE
)

// statkeyToFlowkey derives the canonical 5-tuple flowkey from a tcStatkey,
// dropping PID, comm, and cgroupid — L7 protocol is a property of the flow.
// The Pad field is left at its zero value (unset fields default to zero in Go
// struct literals); it must stay zero for BPF map key equality to work
// correctly, since the kernel compares the full struct byte-for-byte.
func statkeyToFlowkey(k tcStatkey) tcFlowkey {
	proto := k.Proto
	// TCP retransmit rows share the same flow_app_proto entry as regular TCP.
	if proto == protoTCPRetx {
		proto = protoTCPNum
	}

	return tcFlowkey{
		Srcip:   k.Srcip,
		Dstip:   k.Dstip,
		SrcPort: k.SrcPort,
		DstPort: k.DstPort,
		Proto:   proto,
	}
}

// cgroupPath resolves a row's cgroup id. TC and XDP rows only carry one
// when tcCgroups found a v2 hierarchy to resolve it against, and there the
// root cgroup is left out: it is where the kernel's own sockets live (TCP
// RSTs from the per-netns control socket, IPv6 MLD), so it names no workload.
func cgroupPath(id uint64) string {
	if ifaceNames == nil {
		return cGroupToPath(id)
	}

	if !tcCgroups {
		return ""
	}

	if p := cGroupToPath(id); p != "/" {
		return p
	}

	return ""
}

// IPMETA_* in bpf/counter_common.h: statvalue.ipmeta.
const (
	bpfIPMetaDSCP = 0x3f
	bpfIPMetaECT  = 0x40
	bpfIPMetaCE   = 0x80
)

// ecnName names the ECN marks a flow carried: CE outranks ECN-capable.
func ecnName(ipmeta uint8) string {
	switch {
	case ipmeta&bpfIPMetaCE != 0:
		return "CE"
	case ipmeta&bpfIPMetaECT != 0:
		return "ECT" //nolint:misspell // ECN-Capable Transport
	}

	return ""
}

// setTunnel copies a flow_tunnel entry onto e.
func setTunnel(e *statEntry, ti tcTunnelinfo) {
	e.InnerSrcIP, e.InnerDstIP = bytesToAddr(ti.Srcip.In6U.U6Addr8), bytesToAddr(ti.Dstip.In6U.U6Addr8)
	e.InnerProto = protoToString(ti.Proto)
	e.InnerSrcPort, e.InnerDstPort = ti.SrcPort, ti.DstPort
	e.VNI = uint32(ti.Vni[0])<<16 | uint32(ti.Vni[1])<<8 | uint32(ti.Vni[2])
}
