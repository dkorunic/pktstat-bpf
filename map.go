// @license
// Copyright (C) 2025  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"log"
	"sync"
	"time"

	"github.com/cilium/ebpf"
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

type l7BatchBuffers struct {
	keys   []tcFlowkey
	values []uint8
}

var (
	haveBatchMapSupport      bool
	mapMaxEntries            uint32
	possibleCPUs             int
	checkBatchMapSupportOnce sync.Once
	possibleCPUsOnce         sync.Once

	batchPool   sync.Pool
	l7BatchPool sync.Pool

	// netnsNames names namespaces for addStats; refreshed per listMap call.
	netnsNames map[uint32]string

	// flowAppProtoReuse is reused across readFlowAppProto calls; processMap serializes access.
	flowAppProtoReuse map[tcFlowkey]uint8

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

	s := bsliceToString(bs[:])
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

		l7BatchPool = sync.Pool{
			New: func() any {
				return &l7BatchBuffers{
					keys:   make([]tcFlowkey, batchSize),
					values: make([]uint8, batchSize),
				}
			},
		}

		haveBatchMapSupport = checkBatchMapSupport(m)
		mapMaxEntries = m.MaxEntries()
	})

	appProtoByFlow := readFlowAppProto(l7)
	netnsNames = readNetnsNames()

	if haveBatchMapSupport {
		return listMapBatch(m, appProtoByFlow, start, buf)
	}

	// Iterator fallback; may abort on LRU per-CPU churn.
	return listMapIterate(m, appProtoByFlow, start, buf)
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
	proto, found := appProtoByFlow[fk]

	// L7 may be cached on the opposite kprobe direction; try reverse on TCP miss.
	if !found && (key.Proto == protoTCPNum || key.Proto == protoTCPRetx) {
		rev := tcFlowkey{
			Srcip:   fk.Dstip,
			Dstip:   fk.Srcip,
			SrcPort: fk.DstPort,
			DstPort: fk.SrcPort,
			Proto:   fk.Proto,
		}
		proto = appProtoByFlow[rev]
	}

	// --drops: the pid slot carries the drop reason (see bpf/drop.bpf.c).
	pid, reason := key.Pid, ""
	if dropsView {
		pid, reason = 0, dropReasonName(uint32(key.Pid)) //nolint:gosec // reason bits, not a pid
	}

	stats = append(stats, statEntry{
		SrcIP:     bytesToAddr(key.Srcip.In6U.U6Addr8),
		DstIP:     bytesToAddr(key.Dstip.In6U.U6Addr8),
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
		CGroup:    cGroupToPath(key.Cgroupid),
		cgroupID:  key.Cgroupid,
	})

	return stats
}

// readFlowAppProto loads the entire flow_app_proto map into a Go map keyed
// by the canonical tcFlowkey type. Returns nil when m is nil; on iteration
// abort, returns whatever was read before the abort (callers treat a partial
// or empty map the same — affected entries get AppProto = "" / unknown).
func readFlowAppProto(m *ebpf.Map) map[tcFlowkey]uint8 {
	if m == nil {
		return nil
	}

	out := flowAppProtoReuse
	if out == nil {
		out = make(map[tcFlowkey]uint8)
	} else {
		clear(out)
	}

	if haveBatchMapSupport {
		readFlowAppProtoBatch(m, out)
	} else {
		readFlowAppProtoIter(m, out)
	}

	flowAppProtoReuse = out

	return out
}

func readFlowAppProtoBatch(m *ebpf.Map, out map[tcFlowkey]uint8) {
	batch := l7BatchPool.Get().(*l7BatchBuffers) //nolint:forcetypeassert
	defer l7BatchPool.Put(batch)

	keys := batch.keys
	values := batch.values

	var cursor ebpf.MapBatchCursor

	for {
		c, err := m.BatchLookup(&cursor, keys, values, nil)

		for i := range keys[:c] {
			out[keys[i]] = values[i]
		}

		if err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				break
			}

			if !errors.Is(err, ebpf.ErrIterationAborted) {
				log.Printf("flow_app_proto map: unexpected batch error: %v", err)
			}

			break
		}
	}
}

func readFlowAppProtoIter(m *ebpf.Map, out map[tcFlowkey]uint8) {
	var (
		k tcFlowkey
		v uint8
	)

	iter := m.Iterate()
	for iter.Next(&k, &v) {
		out[k] = v
	}

	// Iteration aborts are non-fatal; surface other errors for visibility.
	err := iter.Err()
	if err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		log.Printf("flow_app_proto map: unexpected iteration error: %v", err)
	}
}

// protoTCPRetx is the synthetic BPF retx proto; retx rows share IPPROTO_TCP in flow_app_proto.
const (
	protoTCPRetx uint8 = 253
	protoTCPNum  uint8 = 6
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
