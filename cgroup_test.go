// @license
// Copyright (C) 2026  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// resetCgroupCacheState gives a test a known starting cache. Callers must not
// be parallel: these are package-wide globals.
func resetCgroupCacheState(t *testing.T) {
	t.Helper()

	cGroupCacheLock.Lock()
	cGroupCache = make(map[uint64]string)
	clear(cGroupUnknown)
	clear(cGroupPending)
	cGroupWalkActive = false
	cGroupWalkSize = 0
	cGroupCacheLock.Unlock()

	// Zero the debounce so the next refresh actually walks.
	lastCgroupRefreshNano.Store(0)
}

func TestCGroupToPathZero(t *testing.T) {
	t.Parallel()

	if got := cGroupToPath(0); got != "" {
		t.Errorf("cGroupToPath(0) = %q, want empty (zero id is the no-cgroup sentinel)", got)
	}
}

func TestGetInodeIDExistingPath(t *testing.T) {
	t.Parallel()

	// Per-test tempdir avoids platform-specific paths and auto-cleans.
	tmp := t.TempDir()

	ino, err := getInodeID(tmp)
	if err != nil {
		t.Fatalf("getInodeID(%q): %v", tmp, err)
	}

	if ino == 0 {
		t.Errorf("getInodeID returned zero inode for %q", tmp)
	}

	// Same path → same inode (sanity).
	ino2, err := getInodeID(tmp)
	if err != nil {
		t.Fatalf("getInodeID second call: %v", err)
	}

	if ino != ino2 {
		t.Errorf("getInodeID not stable: %d vs %d", ino, ino2)
	}
}

func TestGetInodeIDMissingPath(t *testing.T) {
	t.Parallel()

	// A path that cannot exist under any sane mount table.
	bogus := filepath.Join(t.TempDir(), "does-not-exist-zZz")

	if _, err := getInodeID(bogus); err == nil {
		t.Errorf("getInodeID(%q) succeeded, want error", bogus)
	}
}

func TestCGroupWalk(t *testing.T) {
	t.Parallel()

	root := t.TempDir()

	// Tree: a/, b/c/, plus file.txt (must be skipped).
	for _, sub := range []string{"a", "b/c"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}

	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	mapping := make(map[uint64]string)
	if err := cGroupWalk(root, mapping); err != nil {
		t.Fatalf("cGroupWalk: %v", err)
	}

	// Expect 4 entries: root + a + b + b/c.
	if len(mapping) < 4 {
		t.Errorf("len(mapping) = %d, want >= 4 (root + 3 subdirs)", len(mapping))
	}

	// Verify the path values are present (we don't know the inode numbers).
	gotPaths := make(map[string]struct{}, len(mapping))
	for _, p := range mapping {
		gotPaths[p] = struct{}{}
	}

	for _, want := range []string{"/", "/a", "/b", "/b/c"} {
		if _, ok := gotPaths[want]; !ok {
			t.Errorf("missing path %q in mapping; got %v", want, gotPaths)
		}
	}

	// The regular file must NOT appear (cGroupWalk filters on d.IsDir()).
	if _, ok := gotPaths["/file.txt"]; ok {
		t.Errorf("regular file leaked into cgroup mapping")
	}
}

// Regression: merge-only walks let ids of removed cgroups accumulate forever.
func TestCgroupCacheRefreshEvictsRemovedDirs(t *testing.T) {
	resetCgroupCacheState(t)

	root := t.TempDir()
	keep := filepath.Join(root, "keep")
	gone := filepath.Join(root, "gone")

	for _, d := range []string{keep, gone} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	keepID, err := getInodeID(keep)
	if err != nil {
		t.Fatalf("getInodeID(keep): %v", err)
	}

	goneID, err := getInodeID(gone)
	if err != nil {
		t.Fatalf("getInodeID(gone): %v", err)
	}

	cgroupCacheRefresh(root)

	cGroupCacheLock.RLock()
	_, haveKeep := cGroupCache[keepID]
	_, haveGone := cGroupCache[goneID]
	cGroupCacheLock.RUnlock()

	if !haveKeep || !haveGone {
		t.Fatalf("first refresh cached keep=%v gone=%v, want both", haveKeep, haveGone)
	}

	if err := os.Remove(gone); err != nil {
		t.Fatalf("rmdir gone: %v", err)
	}

	// Without this the debounce would swallow the second walk.
	lastCgroupRefreshNano.Store(0)
	cgroupCacheRefresh(root)

	cGroupCacheLock.RLock()
	_, haveKeep = cGroupCache[keepID]
	_, haveGone = cGroupCache[goneID]
	cGroupCacheLock.RUnlock()

	if haveGone {
		t.Errorf("id %d still cached after its directory was removed (leak)", goneID)
	}

	if !haveKeep {
		t.Errorf("id %d evicted even though its directory still exists", keepID)
	}
}

// A mkdir mid-walk must survive the walk's wholesale replace.
func TestCgroupInstallPreservesMidWalkMkdir(t *testing.T) {
	resetCgroupCacheState(t)

	const (
		walkedID  uint64 = 1001
		pendingID uint64 = 2002
	)

	cgroupWalkBegin()

	// Stands in for cGroupWatcher handling a cgroup_mkdir mid-walk.
	cGroupCacheLock.Lock()
	if cGroupWalkActive {
		cGroupPending[pendingID] = "/late"
	}
	cGroupCacheLock.Unlock()

	cgroupInstall(map[uint64]string{walkedID: "/walked"})

	cGroupCacheLock.RLock()
	defer cGroupCacheLock.RUnlock()

	if got := cGroupCache[pendingID]; got != "/late" {
		t.Errorf("mid-walk mkdir dropped by install: got %q, want %q", got, "/late")
	}

	if got := cGroupCache[walkedID]; got != "/walked" {
		t.Errorf("walk result missing after install: got %q, want %q", got, "/walked")
	}

	if len(cGroupPending) != 0 {
		t.Errorf("pending buffer not drained: %d entries left", len(cGroupPending))
	}

	if cGroupWalkActive {
		t.Error("walk window still open after install")
	}
}

// Regression: placeholders once lived in the main cache, one per dead id,
// never evicted.
func TestMarkCgroupUnknownStaysBounded(t *testing.T) {
	resetCgroupCacheState(t)

	for i := range cgroupUnknownMax * 2 {
		markCgroupUnknown(uint64(i) + 1)
	}

	cGroupCacheLock.RLock()
	n := len(cGroupUnknown)
	cGroupCacheLock.RUnlock()

	if n > cgroupUnknownMax {
		t.Errorf("negative cache holds %d entries, cap is %d", n, cgroupUnknownMax)
	}

	if n == 0 {
		t.Error("negative cache is empty; entries should persist between overflows")
	}
}

// An unresolvable id must be remembered, or every lookup re-walks the tree.
func TestCGroupToPathUnknownIsRemembered(t *testing.T) {
	resetCgroupCacheState(t)

	// No real cgroup directory can carry this inode number.
	const id uint64 = math.MaxUint64

	want := "cgroup-id: " + strconv.FormatUint(id, 10)

	if got := cGroupToPath(id); got != want {
		t.Fatalf("cGroupToPath(%d) = %q, want %q", id, got, want)
	}

	cGroupCacheLock.RLock()
	_, remembered := cGroupUnknown[id]
	cGroupCacheLock.RUnlock()

	if !remembered {
		t.Error("unresolved id not recorded; every lookup would re-walk the filesystem")
	}

	// Served from the negative cache this time.
	if got := cGroupToPath(id); got != want {
		t.Errorf("second cGroupToPath(%d) = %q, want %q", id, got, want)
	}
}

func TestCGroupWalkToleratesMissingPath(t *testing.T) {
	t.Parallel()

	// Pin rmdir-race tolerance: missing root must return nil, not an error.
	mapping := make(map[uint64]string)

	err := cGroupWalk(filepath.Join(t.TempDir(), "nope"), mapping)
	if err != nil {
		t.Errorf("cGroupWalk on missing root returned %v, want nil (rmdir-race tolerance)", err)
	}

	if len(mapping) != 0 {
		t.Errorf("mapping should be empty when root is missing, got %d entries", len(mapping))
	}
}

// A lookup right after a walk must not walk again, nor remember the id as
// unknown: that is what bounds a burst of dead-cgroup ids to one walk per
// debounce interval while still retrying them later.
func TestCGroupToPathDebouncesWalks(t *testing.T) { //nolint:paralleltest // mutates the package-global cgroup cache
	resetCgroupCacheState(t)

	const id uint64 = math.MaxUint64 - 1

	lastCgroupRefreshNano.Store(time.Now().UnixNano())

	if got, want := cGroupToPath(id), unknownCgroupPath(id); got != want {
		t.Fatalf("cGroupToPath = %q, want placeholder %q", got, want)
	}

	cGroupCacheLock.RLock()
	_, remembered := cGroupUnknown[id]
	cGroupCacheLock.RUnlock()

	if remembered {
		t.Error("an id skipped by the debounce must be retried later, not marked unknown")
	}
}

// The watcher only adds entries, so the cache must report itself overgrown
// once it doubles past the last walk; installing a walk resets the baseline.
func TestCgroupCacheOvergrown(t *testing.T) { //nolint:paralleltest // mutates the package-global cgroup cache
	resetCgroupCacheState(t)

	fresh := make(map[uint64]string)
	for i := range uint64(100) {
		fresh[i+1] = "/live"
	}

	cgroupWalkBegin()
	cgroupInstall(fresh)

	cGroupCacheLock.Lock()
	defer cGroupCacheLock.Unlock()

	if cGroupWalkSize != 100 {
		t.Fatalf("cGroupWalkSize = %d after install, want 100", cGroupWalkSize)
	}

	limit := 2*cGroupWalkSize + cgroupGrowthSlack

	// Fresh ids above the 100 live ones, until the cache sits at the limit.
	for id := uint64(1000); len(cGroupCache) < limit; id++ {
		cGroupCache[id] = "/dead"
	}

	if cgroupCacheOvergrown() {
		t.Fatalf("overgrown at %d entries, limit %d", len(cGroupCache), limit)
	}

	cGroupCache[math.MaxUint64] = "/dead"

	if !cgroupCacheOvergrown() {
		t.Errorf("not overgrown at %d entries, limit %d", len(cGroupCache), limit)
	}
}

// TestCGroupToPathPre55ID covers kernels before 5.5, where the BPF side
// reports a cgroup id as kernfs (generation << 32 | inode) but the walk keys
// paths by the inode stat returns.
func TestCGroupToPathPre55ID(t *testing.T) { //nolint:paralleltest // mutates the package-global cgroup cache
	resetCgroupCacheState(t)

	const (
		ino   uint64 = 2401
		bpfID        = 1<<32 | ino
	)

	cgroupInstall(map[uint64]string{ino: "/system.slice/ssh.service"})

	if got, want := cGroupToPath(bpfID), "/system.slice/ssh.service"; got != want {
		t.Errorf("cGroupToPath(%d) = %q, want %q", bpfID, got, want)
	}

	// From 5.5 a 64-bit stat reports the full id; an exact key must win.
	cgroupInstall(map[uint64]string{ino: "/other", bpfID: "/exact"})

	if got, want := cGroupToPath(bpfID), "/exact"; got != want {
		t.Errorf("cGroupToPath(%d) = %q, want exact match %q", bpfID, got, want)
	}
}

// Real /proc layouts from an Ubuntu 20.04 (5.4) hybrid host.
//
//nolint:dupword // mountinfo repeats fstype as source
const (
	testProcCgroups = `#subsys_name	hierarchy	num_cgroups	enabled
cpuset	6	1	1
cpu	3	96	1
cpuacct	3	96	1
memory	9	143	1
`
	testMountinfo = `25 30 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
31 25 0:26 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:9 - tmpfs tmpfs ro,mode=755
32 31 0:27 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:10 - cgroup2 cgroup2 rw,nsdelegate
37 31 0:32 / /sys/fs/cgroup/cpu,cpuacct rw,nosuid,nodev,noexec,relatime shared:15 - cgroup cgroup rw,cpu,cpuacct
41 31 0:36 / /sys/fs/cgroup/cpuset rw,nosuid,nodev,noexec,relatime shared:19 - cgroup cgroup rw,cpuset
`
)

func writeTestFile(t *testing.T, body string) string {
	t.Helper()

	p := filepath.Join(t.TempDir(), "f")

	err := os.WriteFile(p, []byte(body), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func TestFirstCgroupSubsys(t *testing.T) {
	t.Parallel()

	name, hier, err := firstCgroupSubsys(writeTestFile(t, testProcCgroups))
	if err != nil || name != "cpuset" || hier != 6 {
		t.Errorf("firstCgroupSubsys = %q, %d, %v; want cpuset, 6, nil", name, hier, err)
	}

	_, _, err = firstCgroupSubsys(writeTestFile(t, "#subsys_name\thierarchy\n"))
	if err == nil {
		t.Error("firstCgroupSubsys on an empty table: want error")
	}
}

func TestCgroupMount(t *testing.T) {
	t.Parallel()

	mi := writeTestFile(t, testMountinfo)

	for _, tc := range []struct {
		subsys string
		want   string
		hier   int32
	}{
		{"cpuset", "/sys/fs/cgroup/cpuset", 6},
		// "cpu" must not match the "cpuset" mount, nor "cpuacct" by prefix.
		{"cpu", "/sys/fs/cgroup/cpu,cpuacct", 3},
		{"", "/sys/fs/cgroup/unified", 0},
	} {
		got, err := cgroupMount(mi, tc.subsys, tc.hier)
		if err != nil || got != tc.want {
			t.Errorf("cgroupMount(%q, %d) = %q, %v; want %q", tc.subsys, tc.hier, got, err, tc.want)
		}
	}

	_, err := cgroupMount(mi, "memory", 9)
	if err == nil {
		t.Error("cgroupMount for an unmounted hierarchy: want error")
	}
}

func TestCGroupWalkSkipsUnreadableDir(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}

	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	open := filepath.Join(root, "open")

	for _, d := range []string{filepath.Join(locked, "inner"), open} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	mapping := make(map[uint64]string)
	if err := cGroupWalk(root, mapping); err != nil {
		t.Fatalf("cGroupWalk: %v, want the unreadable subtree skipped", err)
	}

	found := false

	for _, p := range mapping {
		if p == "/open" {
			found = true
		}
	}

	if !found {
		t.Errorf("sibling of an unreadable dir missing from walk: %v", mapping)
	}
}
