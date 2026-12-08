// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// withFlags swaps the package-level flag pointers used by the apply* helpers
// for the duration of the test. The helpers dereference these pointers
// directly, so leaving them nil would panic. Tests calling withFlags must NOT
// run with t.Parallel — the swap mutates shared state.
func withFlags(t *testing.T, maxEnt uint, noArpFlag bool) {
	t.Helper()

	savedMax := maxEntries
	savedNoARP := noARP

	t.Cleanup(func() {
		maxEntries = savedMax
		noARP = savedNoARP
	})

	m := maxEnt
	n := noArpFlag
	maxEntries = &m
	noARP = &n
}

// withAggregate swaps the aggregation flag state for the duration of the test,
// mirroring withFlags. keyFn nil means a grand total (the BPF fast path);
// non-nil means --aggregate-by, which must stay on the per-flow path.
func withAggregate(t *testing.T, on bool, keyFn func(statEntry) string) {
	t.Helper()

	savedAggregate := aggregate
	savedKeyFn := aggregateKeyFn

	t.Cleanup(func() {
		aggregate = savedAggregate
		aggregateKeyFn = savedKeyFn
	})

	a := on
	aggregate = &a
	aggregateKeyFn = keyFn
}

func TestApplyMaxEntriesPatchesTCMaps(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 16384, false)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyMaxEntries(spec)

	for _, name := range []string{"pkt_count", "flow_app_proto"} {
		m, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("map %q missing from TC spec", name)
		}

		if m.MaxEntries != 16384 {
			t.Errorf("TC %s.MaxEntries = %d, want 16384", name, m.MaxEntries)
		}
	}
}

func TestApplyMaxEntriesPatchesKprobeFlowRTT(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 8192, false)

	spec, err := loadKprobe()
	if err != nil {
		t.Fatalf("loadKprobe: %v", err)
	}

	applyMaxEntries(spec)

	m, ok := spec.Maps["flow_rtt"]
	if !ok {
		t.Fatal("map flow_rtt missing from KProbe spec")
	}

	if m.MaxEntries != 8192 {
		t.Errorf("KProbe flow_rtt.MaxEntries = %d, want 8192", m.MaxEntries)
	}

	if int(m.KeySize) != binary.Size(tcFlowkey{}) || m.ValueSize != 4 {
		t.Errorf("flow_rtt key/value = %d/%d, want %d/4", m.KeySize, m.ValueSize, binary.Size(tcFlowkey{}))
	}
}

func TestApplyMaxEntriesPatchesCgroupSkbSockInfo(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 32768, false)

	spec, err := loadCgroupSkb()
	if err != nil {
		t.Fatalf("loadCgroupSkb: %v", err)
	}

	applyMaxEntries(spec)

	for _, name := range []string{"pkt_count", "flow_app_proto", "sock_info"} {
		m, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("map %q missing from CgroupSkb spec", name)
		}

		if m.MaxEntries != 32768 {
			t.Errorf("CgroupSkb %s.MaxEntries = %d, want 32768", name, m.MaxEntries)
		}
	}
}

func TestApplyMaxEntriesZeroIsNoOp(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 0, false)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	// Capture pre-patch defaults so we can diff against them.
	before := make(map[string]uint32, len(spec.Maps))
	for name, m := range spec.Maps {
		before[name] = m.MaxEntries
	}

	applyMaxEntries(spec)

	for name, prev := range before {
		if spec.Maps[name].MaxEntries != prev {
			t.Errorf("map %q changed under maxEntries=0: %d → %d",
				name, prev, spec.Maps[name].MaxEntries)
		}
	}
}

func TestApplyArpEnabledOff(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 0, true)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyArpEnabled(spec)

	v, ok := spec.Variables["arp_enabled"]
	if !ok {
		t.Fatal("arp_enabled variable missing from TC spec")
	}

	var got uint8
	if err := v.Get(&got); err != nil {
		t.Fatalf("variable Get: %v", err)
	}

	if got != 0 {
		t.Errorf("arp_enabled = %d, want 0 when --no-arp", got)
	}
}

func TestApplyArpEnabledOnLeavesDefault(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 0, false)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyArpEnabled(spec)

	v := spec.Variables["arp_enabled"]

	var got uint8
	if err := v.Get(&got); err != nil {
		t.Fatalf("variable Get: %v", err)
	}

	// BPF-side default in counter_common.h is 1 (ARP capture enabled).
	if got != 1 {
		t.Errorf("arp_enabled = %d, want 1 (BPF default)", got)
	}
}

func TestApplyCgrpfsMagicOnCgroupSkbSpec(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	// withFlags isolates global state across tests, even though we pass magic explicitly.
	withFlags(t, 0, false)

	spec, err := loadCgroupSkb()
	if err != nil {
		t.Fatalf("loadCgroupSkb: %v", err)
	}

	const magic uint64 = 0x63677270 // Cgroup2FsMagic

	if err := applyCgrpfsMagic(spec, magic); err != nil {
		t.Fatalf("applyCgrpfsMagic: %v", err)
	}

	v, ok := spec.Variables["cgrpfs_magic"]
	if !ok {
		t.Fatal("cgrpfs_magic variable missing from CgroupSkb spec")
	}

	var got uint64
	if err := v.Get(&got); err != nil {
		t.Fatalf("variable Get: %v", err)
	}

	if got != magic {
		t.Errorf("cgrpfs_magic = 0x%x, want 0x%x", got, magic)
	}
}

func TestApplyCgrpfsMagicMissingVariableIsNoOp(t *testing.T) { //nolint:paralleltest // mutates spec.Variables map
	// Simulate a spec without cgrpfs_magic by deleting it from the TC spec.
	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	delete(spec.Variables, "cgrpfs_magic")

	// Must not error or panic on the missing variable.
	if err := applyCgrpfsMagic(spec, 0xdeadbeef); err != nil {
		t.Errorf("applyCgrpfsMagic on spec without variable returned error: %v", err)
	}
}

func TestApplyMaxEntriesIgnoresMissingMaps(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 4096, false)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	// TC spec lacks sock_info; guards against silent additions.
	if _, has := spec.Maps["sock_info"]; has {
		t.Skip("TC spec unexpectedly has sock_info; test no longer guards the missing-map path")
	}

	// Missing-map branch must not panic and must still patch present maps.
	applyMaxEntries(spec)

	if spec.Maps["pkt_count"].MaxEntries != 4096 {
		t.Errorf("pkt_count not patched after missing-map fallthrough")
	}
}

// Sanity that loadTc / loadCgroupSkb actually returns usable specs. Without
// this, a corrupt embedded .o would manifest as flaky downstream test failures
// (Maps[...] returning nil) rather than a clean diagnostic.
func TestEmbeddedSpecsLoadable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		loader func() (*ebpf.CollectionSpec, error)
	}{
		{"tc", loadTc},
		{"xdp", loadXdp},
		{"kprobe", loadKprobe},
		{"cgroupSkb", loadCgroupSkb},
		{"cgroup", loadCgroup},
	}

	for _, c := range cases {
		spec, err := c.loader()
		if err != nil {
			t.Errorf("%s loader failed: %v", c.name, err)

			continue
		}

		if spec == nil {
			t.Errorf("%s loader returned nil spec", c.name)
		}
	}
}

// The counter programs must all expose total_count as a 1-entry per-CPU array.
// An LRU hash here would silently reintroduce the eviction undercount that the
// map exists to avoid, so assert the type explicitly.
func TestTotalCountMapShape(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		loader func() (*ebpf.CollectionSpec, error)
	}{
		{"tc", loadTc},
		{"xdp", loadXdp},
		{"kprobe", loadKprobe},
		{"cgroupSkb", loadCgroupSkb},
	}

	for _, c := range cases {
		spec, err := c.loader()
		if err != nil {
			t.Fatalf("%s loader failed: %v", c.name, err)
		}

		m, ok := spec.Maps["total_count"]
		if !ok {
			t.Errorf("%s: total_count map missing", c.name)

			continue
		}

		if m.Type != ebpf.PerCPUArray {
			t.Errorf("%s: total_count type = %v, want PerCPUArray", c.name, m.Type)
		}

		if m.MaxEntries != 1 {
			t.Errorf("%s: total_count MaxEntries = %d, want 1", c.name, m.MaxEntries)
		}
	}
}

// --max-entries sizes the per-flow maps; total_count is a fixed single slot
// and must not be swept up by that patch.
func TestApplyMaxEntriesLeavesTotalCount(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 16384, false)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyMaxEntries(spec)

	if got := spec.Maps["total_count"].MaxEntries; got != 1 {
		t.Errorf("total_count MaxEntries = %d, want 1 (unaffected by --max-entries)", got)
	}
}

func TestApplyAggregateOnlyTotals(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withAggregate(t, true, nil)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyAggregateOnly(spec)

	v, ok := spec.Variables["aggregate_only"]
	if !ok {
		t.Fatal("aggregate_only variable missing from TC spec")
	}

	var got uint8
	if err := v.Get(&got); err != nil {
		t.Fatalf("variable Get: %v", err)
	}

	if got != 1 {
		t.Errorf("aggregate_only = %d, want 1 under --aggregate", got)
	}
}

// --aggregate-by needs the per-flow rows, so it must leave the per-flow write
// path enabled even though *aggregate is set.
func TestApplyAggregateOnlyGroupedLeavesDefault(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	keyFn, ok := aggKeyFunc("proto")
	if !ok {
		t.Fatal("aggKeyFunc(proto) not found")
	}

	withAggregate(t, true, keyFn)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyAggregateOnly(spec)

	var got uint8
	if err := spec.Variables["aggregate_only"].Get(&got); err != nil {
		t.Fatalf("variable Get: %v", err)
	}

	if got != 0 {
		t.Errorf("aggregate_only = %d, want 0 under --aggregate-by", got)
	}
}

func TestApplyAggregateOnlyOffLeavesDefault(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withAggregate(t, false, nil)

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyAggregateOnly(spec)

	var got uint8
	if err := spec.Variables["aggregate_only"].Get(&got); err != nil {
		t.Fatalf("variable Get: %v", err)
	}

	if got != 0 {
		t.Errorf("aggregate_only = %d, want 0 (BPF default)", got)
	}
}

// The cgroup_mkdir tracer does not include counter_common.h; the patcher must
// no-op rather than panic on a spec without the variable.
func TestApplyAggregateOnlyMissingVariableIsNoOp(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withAggregate(t, true, nil)

	spec, err := loadCgroup()
	if err != nil {
		t.Fatalf("loadCgroup: %v", err)
	}

	if _, ok := spec.Variables["aggregate_only"]; ok {
		t.Fatal("cgroup spec unexpectedly exposes aggregate_only")
	}

	applyAggregateOnly(spec)
}

func TestReadTotalsNilMap(t *testing.T) {
	t.Parallel()

	if _, err := readTotals(nil, time.Now()); err == nil {
		t.Error("readTotals(nil) must return an error, not a zero row")
	}
}

// withFilter installs a parsed --host/--port/--proto filter for the duration
// of the test. Not parallel-safe, like withFlags.
func withFilter(t *testing.T, hosts, ports, protos string) {
	t.Helper()

	saved := flowFilterCfg

	t.Cleanup(func() { flowFilterCfg = saved })

	f, err := parseFlowFilter(hosts, ports, protos, nil)
	if err != nil {
		t.Fatalf("parseFlowFilter: %v", err)
	}

	flowFilterCfg = f
}

// The Go-side filter encodings must fill the BPF variables exactly; a size
// drift between bpf/counter.h and output.go would make Set fail at load time
// on a real host, so catch it here on every spec that carries the filter.
func TestFilterVariableSizesMatchBPF(t *testing.T) {
	t.Parallel()

	var f flowFilterSpec

	want := map[string]int{
		"filter_nets":   binary.Size(f.bpfNets()),
		"filter_ports":  binary.Size(f.bpfPorts()),
		"filter_protos": binary.Size(f.bpfProtos()),
		"filter_netns":  binary.Size(f.bpfNetns()),
	}

	for i, load := range []func() (*ebpf.CollectionSpec, error){loadTc, loadXdp, loadKprobe, loadCgroupSkb, loadDrop} {
		spec, err := load()
		if err != nil {
			t.Fatalf("spec %d: %v", i, err)
		}

		name := strconv.Itoa(i)

		for v, size := range want {
			vs, ok := spec.Variables[v]
			if !ok {
				t.Errorf("%s spec lacks %s", name, v)

				continue
			}

			if int(vs.Size()) != size {
				t.Errorf("%s %s is %d bytes, Go encodes %d", name, v, vs.Size(), size)
			}
		}
	}
}

func TestApplyFlowFilterPatchesSpec(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFilter(t, "10.0.0.0/8,2001:db8::/32", "443", "tcp")

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	applyFlowFilter(spec)

	for name, want := range map[string]uint32{"filter_enabled": 1, "filter_ports_on": 1, "filter_protos_on": 1} {
		var got uint8
		if err := spec.Variables[name].Get(&got); err != nil || uint32(got) != want {
			t.Errorf("%s = %d (err %v), want %d", name, got, err, want)
		}
	}

	var cnt uint32
	if err := spec.Variables["filter_nets_cnt"].Get(&cnt); err != nil || cnt != 2 {
		t.Errorf("filter_nets_cnt = %d (err %v), want 2", cnt, err)
	}

	var ports [filterPortWords]uint64
	if err := spec.Variables["filter_ports"].Get(&ports); err != nil {
		t.Fatalf("filter_ports Get: %v", err)
	}

	if ports[443/64]&(1<<(443%64)) == 0 {
		t.Error("port 443 bit not set in filter_ports")
	}

	var protos [filterProtoWords]uint64
	if err := spec.Variables["filter_protos"].Get(&protos); err != nil || protos[0] != 1<<6 {
		t.Errorf("filter_protos[0] = %#x (err %v), want only bit 6 (TCP)", protos[0], err)
	}
}

func TestApplyFlowFilterOffLeavesDefault(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFilter(t, "", "", "")

	spec, err := loadKprobe()
	if err != nil {
		t.Fatalf("loadKprobe: %v", err)
	}

	applyFlowFilter(spec)

	var got uint8
	if err := spec.Variables["filter_enabled"].Get(&got); err != nil || got != 0 {
		t.Errorf("filter_enabled = %d (err %v), want 0 without filter flags", got, err)
	}
}

// The cgroup_mkdir tracer has no filter; the patcher must skip it, not fatal.
func TestApplyFlowFilterMissingVariableIsNoOp(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFilter(t, "10.0.0.1", "", "")

	spec, err := loadCgroup()
	if err != nil {
		t.Fatalf("loadCgroup: %v", err)
	}

	applyFlowFilter(spec)
}

// statkey.dir must sit in the former tail padding: growing the key would
// change pkt_count's KeySize and every per-flow row.
func TestStatkeyDirKeepsKeySize(t *testing.T) {
	t.Parallel()

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	if got, want := int(spec.Maps["pkt_count"].KeySize), binary.Size(tcStatkey{}); got != want || got != 72 {
		t.Errorf("pkt_count KeySize = %d, Go statkey = %d, want both 72", got, want)
	}

	for _, prog := range []string{"tc_ingress", "tc_egress"} {
		if _, ok := spec.Programs[prog]; !ok {
			t.Errorf("TC spec lacks program %q", prog)
		}
	}
}

// The new tcp_flags byte (plus explicit pad) grows statvalue to 24 bytes;
// Go and C must agree or every per-CPU read misparses.
func TestStatvalueSize(t *testing.T) {
	t.Parallel()

	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}

	for _, name := range []string{tcMapPktCount, tcMapTotalCount} {
		if got, want := int(spec.Maps[name].ValueSize), binary.Size(tcStatvalue{}); got != want || got != 24 {
			t.Errorf("%s ValueSize = %d, Go statvalue = %d, want both 24", name, got, want)
		}
	}
}

// NAT keys are converted to tcFlowkey and back, so both layouts must match
// the one in counter_common.h, and nat_xlat must follow --max-entries.
func TestNatSpec(t *testing.T) { //nolint:paralleltest // mutates package-level flag globals
	withFlags(t, 4096, false)

	spec, err := loadNat()
	if err != nil {
		t.Fatalf("loadNat: %v", err)
	}

	applyMaxEntries(spec)

	m := spec.Maps["nat_xlat"]
	if int(m.KeySize) != binary.Size(tcFlowkey{}) || int(m.ValueSize) != binary.Size(natNatval{}) {
		t.Errorf("nat_xlat key/value = %d/%d, want %d/%d", m.KeySize, m.ValueSize, binary.Size(tcFlowkey{}), binary.Size(natNatval{}))
	}

	if m.MaxEntries != 4096 {
		t.Errorf("nat_xlat.MaxEntries = %d, want 4096", m.MaxEntries)
	}

	if _, ok := spec.Programs["nf_nat_manip_pkt"]; !ok {
		t.Error("NAT spec lacks program nf_nat_manip_pkt")
	}
}

func TestShrinkUnusedMaps(t *testing.T) {
	t.Parallel()

	spec, err := loadDrop()
	if err != nil {
		t.Fatalf("loadDrop: %v", err)
	}

	shrinkUnusedMaps(spec, "flow_rtt", "flow_dns", "no_such_map")

	for _, name := range []string{"flow_rtt", "flow_dns"} {
		if got := spec.Maps[name].MaxEntries; got != 1 {
			t.Errorf("%s.MaxEntries = %d, want 1", name, got)
		}
	}

	if got := spec.Maps[dropMapPktCount].MaxEntries; got == 1 {
		t.Error("pkt_count was shrunk too")
	}
}

func TestSkipFinalInterval(t *testing.T) {
	t.Parallel()

	const iv = 10 * time.Second

	for _, tt := range []struct {
		name           string
		elapsed        time.Duration
		done, reported bool
		want           bool
	}{
		{name: "regular tick", elapsed: iv, done: false, reported: true, want: false},
		{name: "sliver after earlier reports", elapsed: time.Millisecond, done: true, reported: true, want: true},
		{name: "long partial window", elapsed: 6 * time.Second, done: true, reported: true, want: false},
		// --timeout shorter than half the interval: the only window must be
		// reported, or the run prints nothing and never checks thresholds.
		{name: "only window", elapsed: 3 * time.Second, done: true, reported: false, want: false},
	} {
		if got := skipFinalInterval(tt.done, tt.reported, tt.elapsed, iv); got != tt.want {
			t.Errorf("%s: skipFinalInterval = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSplitIfaceNames(t *testing.T) {
	t.Parallel()

	got := splitIfaceNames(" eth0,eth1,,eth0 , eth1")
	if want := []string{"eth0", "eth1"}; !slices.Equal(got, want) {
		t.Errorf("splitIfaceNames = %q, want %q", got, want)
	}
}

// TestSetSpecFlagCgroupCompat pins the cgroup-mode compat flags: both must
// exist as u8 defaulting to 1, and setSpecFlag must clear them, or older
// kernels would keep the helper calls they cannot load.
func TestSetSpecFlagCgroupCompat(t *testing.T) {
	t.Parallel()

	spec, err := loadCgroupSkb()
	if err != nil {
		t.Fatalf("loadCgroupSkb: %v", err)
	}

	for _, name := range []string{"task_helper_ok", "sock_cookie_ok"} {
		v, ok := spec.Variables[name]
		if !ok {
			t.Fatalf("%s missing from cgroup spec", name)
		}

		var got uint8

		err = v.Get(&got)
		if err != nil || got != 1 {
			t.Fatalf("%s default = %d (err %v), want 1", name, got, err)
		}

		setSpecFlag(spec, name, 0)

		err = v.Get(&got)
		if err != nil || got != 0 {
			t.Errorf("%s after setSpecFlag = %d (err %v), want 0", name, got, err)
		}
	}
}
