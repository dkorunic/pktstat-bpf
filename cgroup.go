// @license
// Copyright (C) 2025  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf/perf"
)

const (
	CGroupRootPath           = "/sys/fs/cgroup"
	CGroupRootPathUnified    = "/sys/fs/cgroup/unified"
	PerfBufferPages          = 16
	Cgroup1FsMagic           = 0x27e0eb
	Cgroup2FsMagic           = 0x63677270
	TmpFsMagic               = 0x1021994
	cgroupRefreshMinInterval = 250 * time.Millisecond

	// cgroupUnknownMax bounds the negative cache; unresolvable ids (cgroups
	// that died before we saw their traffic) would otherwise accumulate for
	// the life of the process.
	cgroupUnknownMax = 4096
)

var (
	// cgroupRoot is the hierarchy walked to resolve ids, and paths are shown
	// relative to it. Under v1 it must be the hierarchy the BPF side reads
	// ids from, since each v1 hierarchy has its own id space. Set by
	// setCgroupHierarchy before cGroupCacheInit.
	cgroupRoot = CGroupRootPath
	// cgroupHier filters cgroup_mkdir events to that hierarchy; -1 = any.
	cgroupHier int32 = -1

	// cGroupCache holds live cgroup id → path. Walks replace it wholesale
	// (see cgroupInstall) so removed cgroups expire and a reused kernfs id
	// cannot answer with the previous occupant's path.
	cGroupCache     = make(map[uint64]string)
	cGroupCacheLock sync.RWMutex
	cGroupRebuildMu sync.Mutex // serialises FS walks
	cGroupInitOnce  sync.Once

	// cGroupUnknown records ids no walk resolved, purely so repeat lookups
	// skip the walk; the placeholder text is a pure function of the id, so
	// only membership matters. Guarded by cGroupCacheLock.
	cGroupUnknown = make(map[uint64]struct{})

	// cGroupPending buffers cgroup_mkdir events seen mid-walk: the walk
	// cannot observe them, so cgroupInstall layers them over its result
	// instead of letting the replace drop them. Guarded by cGroupCacheLock.
	cGroupPending    = make(map[uint64]string)
	cGroupWalkActive bool

	// cGroupWalkSize is the cache size the last walk installed. The watcher
	// only ever adds (there is no rmdir event), so it triggers a fresh walk
	// once the cache outgrows twice this — see cgroupCacheOvergrown.
	// Guarded by cGroupCacheLock.
	cGroupWalkSize int
	// lastCgroupRefreshNano coalesces bursty refresh callers against the last walk.
	lastCgroupRefreshNano atomic.Int64
)

// unknownCgroupPath renders the placeholder for an unresolved id. Deterministic
// in id, which is why cGroupUnknown stores membership only.
func unknownCgroupPath(id uint64) string {
	return "cgroup-id: " + strconv.FormatUint(id, 10)
}

// cgroupWalkBegin opens the window in which cgroup_mkdir events are buffered,
// since a walk cannot observe directories created after it passes them.
//
// Caller must hold cGroupRebuildMu across begin → walk → install: a single
// cGroupWalkActive flag cannot represent overlapping windows.
func cgroupWalkBegin() {
	cGroupCacheLock.Lock()
	defer cGroupCacheLock.Unlock()

	clear(cGroupPending)

	cGroupWalkActive = true
}

// cgroupInstall publishes fresh as the cache and closes the walk window. The
// walk is authoritative — that is what bounds the map — with mid-walk mkdir
// events layered back on top. Takes ownership of fresh.
func cgroupInstall(fresh map[uint64]string) {
	cGroupCacheLock.Lock()
	defer cGroupCacheLock.Unlock()

	maps.Copy(fresh, cGroupPending)
	clear(cGroupPending)

	cGroupWalkActive = false
	cGroupCache = fresh
	cGroupWalkSize = len(fresh)
}

// cgroupGrowthSlack keeps a small or freshly empty cache from re-walking on
// every few mkdirs.
const cgroupGrowthSlack = 1024

// cgroupCacheOvergrown reports whether mkdir events have grown the cache past
// twice the last walk. Only walks remove dead cgroups, so without this a
// long run on a node with pod churn accumulates them indefinitely. Caller
// holds cGroupCacheLock.
func cgroupCacheOvergrown() bool {
	return len(cGroupCache) > 2*cGroupWalkSize+cgroupGrowthSlack
}

// cachedPath looks id up in the cache, falling back to its low 32 bits.
// Before 5.5 a cgroup id is kernfs (generation << 32 | inode) while stat
// reports the inode alone, so walked entries are keyed without the
// generation. From 5.5 a 64-bit stat returns the full id, so the exact key
// hits; walked keys then always carry the generation, so the fallback cannot
// match an unrelated cgroup. Caller holds cGroupCacheLock.
func cachedPath(id uint64) (string, bool) {
	if p, ok := cGroupCache[id]; ok {
		return p, true
	}

	if id>>32 == 0 {
		return "", false
	}

	p, ok := cGroupCache[id&math.MaxUint32]

	return p, ok
}

// markCgroupUnknown records an unresolved id so the next lookup skips the
// walk. Overflow drops the whole set rather than evicting one entry: this only
// suppresses walks, so forgetting costs a walk, never correctness.
func markCgroupUnknown(id uint64) {
	cGroupCacheLock.Lock()
	defer cGroupCacheLock.Unlock()

	if len(cGroupUnknown) >= cgroupUnknownMax {
		clear(cGroupUnknown)
	}

	cGroupUnknown[id] = struct{}{}
}

// cGroupToPath resolves a cgroup id to its path, walking the filesystem at
// most once per unresolved id: misses are remembered and answered with a
// "cgroup-id: N" placeholder thereafter.
//
// Returns "" only for id 0, the no-cgroup sentinel. Safe for concurrent use.
func cGroupToPath(id uint64) string {
	if id == 0 {
		return ""
	}

	cGroupCacheLock.RLock()
	p, ok := cachedPath(id)
	_, unknown := cGroupUnknown[id]
	cGroupCacheLock.RUnlock()

	if ok {
		return p
	}

	if unknown {
		return unknownCgroupPath(id)
	}

	// Single-walker gate prevents a thundering-herd of duplicate FS walks.
	cGroupRebuildMu.Lock()
	defer cGroupRebuildMu.Unlock()

	// Re-check: another goroutine may have populated `id` while we waited.
	cGroupCacheLock.RLock()
	p, ok = cachedPath(id)
	hint := len(cGroupCache)
	cGroupCacheLock.RUnlock()

	if ok {
		return p
	}

	// A walk just ran (for another id, a refresh or startup) and did not
	// find this one either. Answer with the placeholder without walking
	// again or marking the id unknown: a burst of unresolvable ids — dead
	// pods on a churning node — then costs one walk per debounce interval
	// instead of one per id, and the id is retried after the interval.
	if time.Now().UnixNano()-lastCgroupRefreshNano.Load() < int64(cgroupRefreshMinInterval) {
		return unknownCgroupPath(id)
	}

	cgroupWalkBegin()

	// Walk outside the cache lock so readers aren't blocked.
	fresh := make(map[uint64]string, hint)
	_ = cGroupWalk(cgroupRoot, fresh)

	cgroupInstall(fresh)

	lastCgroupRefreshNano.Store(time.Now().UnixNano())

	cGroupCacheLock.RLock()
	p, ok = cachedPath(id)
	cGroupCacheLock.RUnlock()

	if ok {
		return p
	}

	// Gone, or outside the hierarchy we walk.
	markCgroupUnknown(id)

	return unknownCgroupPath(id)
}

// cGroupCacheInit initializes the cgroup cache and starts a goroutine to watch the cgroup filesystem for create events.
//
// The function creates an empty map to store the cgroup IDs and their corresponding paths and then starts a goroutine to watch the cgroup filesystem for create events. When a create event is received, the goroutine refreshes the cache.
//
// The function is safe to call concurrently.
func cGroupCacheInit() {
	cGroupInitOnce.Do(func() {
		cGroupCacheLock.Lock()
		cGroupCache = make(map[uint64]string)
		clear(cGroupUnknown)
		clear(cGroupPending)
		cGroupCacheLock.Unlock()

		cgroupCacheRefresh(cgroupRoot)
	})
}

// cgroupCacheRefresh refreshes the cache with the current cgroup paths.
//
// The walk runs outside any lock and its result replaces the cache rather than
// merging into it — that is what expires removed cgroups. cGroupRebuildMu is
// held throughout so concurrent callers do not each trigger a walk.
//
// Debounced via lastCgroupRefreshNano: when bursts of LostSamples events
// arrive (or many cold misses queue behind one walker), all but the first
// caller returns immediately rather than re-walking the filesystem.
//
// The function is safe to call concurrently.
func cgroupCacheRefresh(dir string) {
	now := time.Now().UnixNano()
	if now-lastCgroupRefreshNano.Load() < int64(cgroupRefreshMinInterval) {
		return
	}

	cGroupRebuildMu.Lock()
	defer cGroupRebuildMu.Unlock()

	// Re-check under the lock to coalesce queued callers.
	now = time.Now().UnixNano()
	if now-lastCgroupRefreshNano.Load() < int64(cgroupRefreshMinInterval) {
		return
	}

	cGroupCacheLock.RLock()
	hint := len(cGroupCache)
	cGroupCacheLock.RUnlock()

	cgroupWalkBegin()

	fresh := make(map[uint64]string, hint)
	_ = cGroupWalk(dir, fresh)

	cgroupInstall(fresh)

	lastCgroupRefreshNano.Store(time.Now().UnixNano())
}

// cGroupWalk walks the cgroup filesystem and returns a mapping of cgroup IDs to their corresponding paths.
//
// The function takes a directory as an argument, which is the root of the cgroup filesystem. It walks the directory and its subdirectories, and for each subdirectory, it extracts the cgroup ID from the subdirectory's inode using `getInodeID`.
// The function returns a mapping of cgroup IDs to their corresponding paths. If an error occurs during the walk, it is returned as the second argument.
//
// Under v1 dir must be a single hierarchy (see setCgroupHierarchy): each has
// its own id space, so walking all of /sys/fs/cgroup lets ids collide.
//
// The function is safe to call concurrently.
func cGroupWalk(dir string, mapping map[uint64]string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Tolerate races with rmdir.
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}

			// Skip an unreadable subtree rather than abort: cgroupInstall
			// replaces the whole cache with whatever the walk collected.
			if d != nil && d.IsDir() && path != dir {
				return fs.SkipDir
			}

			return err
		}

		if !d.IsDir() {
			return nil
		}

		i, err := getInodeID(path)
		if err != nil {
			// Tolerate races with rmdir.
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}

			return err
		}

		p := strings.TrimPrefix(path, dir)
		if p == "" {
			p = "/"
		}

		mapping[i] = safeText(p) // names in delegated subtrees are user-chosen

		return nil
	})
}

// getInodeID returns the inode number of the file at the given path.
//
// The function takes a path as an argument, and returns the inode number of the file at that path. If an error occurs during the retrieval of the inode number, it is returned as the second argument.
//
// The function is safe to call concurrently.
func getInodeID(path string) (uint64, error) {
	var s syscall.Stat_t
	if err := syscall.Stat(path, &s); err != nil {
		return 0, err
	}

	return s.Ino, nil
}

// cGroupWatcher watches the cgroup filesystem for create events and updates the cgroup cache with the new cgroup IDs and their corresponding paths.
//
// The function takes a cgroupObjects structure as an argument, which contains the file descriptors of the cgroup filesystem and the perf event map. The function returns a perf.Reader object which can be used to read the events from the perf event map, and an error if any occurred during the creation of the perf.Reader object.
//
// The function is safe to call concurrently.
//
// The returned perf.Reader object will be closed when the returned error is ErrClosed.
func cGroupWatcher(objs cgroupObjects) (*perf.Reader, error) {
	rd, err := perf.NewReader(objs.PerfCgroupEvent, PerfBufferPages*os.Getpagesize())
	if err != nil {
		return nil, err
	}

	go func() {
		var (
			event cgroupCgroupevent
			r     perf.Record
			err   error
		)

		for {
			r, err = rd.Read()
			if err != nil {
				if errors.Is(err, perf.ErrClosed) {
					return
				}

				// Sleep to avoid tight-spin on persistent errors.
				log.Printf("cGroupWatcher: perf read error: %v", err)
				time.Sleep(10 * time.Millisecond)

				continue
			}

			// Lost samples → may have missed mkdirs; rebuild from FS.
			if r.LostSamples > 0 {
				cgroupCacheRefresh(cgroupRoot)

				continue
			}

			if _, err = binary.Decode(r.RawSample, binary.LittleEndian, &event); err != nil {
				continue
			}

			// v1: another hierarchy's ids would collide with ours.
			if cgroupHier >= 0 && event.HierarchyId != cgroupHier {
				continue
			}

			// The kernel reports the path from the hierarchy root.
			cgroupPath := safeText(bsliceToString(event.Path[:]))
			if cgroupPath == "" {
				cgroupPath = "/"
			}

			cGroupCacheLock.Lock()
			cGroupCache[event.Cgroupid] = cgroupPath
			// A walk in flight cannot have seen this mkdir; stash it.
			if cGroupWalkActive {
				cGroupPending[event.Cgroupid] = cgroupPath
			}

			delete(cGroupUnknown, event.Cgroupid)

			overgrown := cgroupCacheOvergrown()
			cGroupCacheLock.Unlock()

			// Outside the lock: the refresh takes it itself.
			if overgrown {
				cgroupCacheRefresh(cgroupRoot)
			}
		}
	}()

	return rd, nil
}

// getCgroupFsMagic detects which cgroup hierarchy is mounted at /sys/fs/cgroup
// and returns the value to patch into the BPF-side `cgrpfs_magic` global so
// the verifier can fold the v1/v2 branch at load time.
//
// Returns one of:
//   - Cgroup1FsMagic — cgroup v1 only (legacy).
//   - Cgroup2FsMagic — the v2 unified hierarchy at /sys/fs/cgroup, or a
//     hybrid systemd setup (tmpfs root, v2 at /sys/fs/cgroup/unified).
//     systemd mirrors every unit into the v2 hierarchy under hybrid, so its
//     ids (bpf_get_current_cgroup_id, bpf_skb_cgroup_id) name the service,
//     while the v1 subsys[0] hierarchy (cpuset) usually has only a root.
//
// The function is safe to call concurrently.
func getCgroupFsMagic() (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(CGroupRootPath, &stat); err != nil {
		return 0, err
	}

	switch stat.Type {
	case Cgroup1FsMagic:
		log.Printf("Detected cgroup v1 (legacy mode)")

		return Cgroup1FsMagic, nil
	case Cgroup2FsMagic:
		log.Printf("Detected cgroup v2 (unified mode)")

		return Cgroup2FsMagic, nil
	case TmpFsMagic:
		err := syscall.Statfs(CGroupRootPathUnified, &stat)
		if err == nil && stat.Type == Cgroup2FsMagic {
			log.Printf("Detected cgroup v1 and v2 in hybrid mode, using v2")

			return Cgroup2FsMagic, nil
		}

		log.Printf("Detected cgroup v1 (legacy)")

		return Cgroup1FsMagic, nil
	}

	return 0, fmt.Errorf("unknown cgroup magic type %v", stat.Type)
}

// setCgroupHierarchy points the cgroup cache at the hierarchy whose ids the
// BPF side reports. Under v2 that is the unified hierarchy: /sys/fs/cgroup,
// or /sys/fs/cgroup/unified on a hybrid host. Under v1 the
// BPF side reads task->cgroups->subsys[0] (subsys0 true), whose hierarchy is
// found from /proc/cgroups and /proc/self/mountinfo; cgroup mode without
// that walk (subsys0 false) reports the socket's v2 cgroup instead.
func setCgroupHierarchy(magic uint64, subsys0 bool) {
	if magic == Cgroup2FsMagic {
		var stat syscall.Statfs_t

		err := syscall.Statfs(CGroupRootPath, &stat)
		if err == nil && stat.Type != Cgroup2FsMagic {
			cgroupRoot = CGroupRootPathUnified
		}

		cgroupHier = 0

		return
	}

	hier := int32(0)
	name := ""

	if subsys0 {
		var err error

		name, hier, err = firstCgroupSubsys("/proc/cgroups")
		if err != nil {
			log.Printf("Unable to read /proc/cgroups, cgroup paths may be wrong: %v", err)

			return
		}
	}

	root, err := cgroupMount("/proc/self/mountinfo", name, hier)
	if err != nil {
		log.Printf("Unable to find the cgroup hierarchy of %q, cgroup paths may be wrong: %v", name, err)

		return
	}

	cgroupRoot, cgroupHier = root, hier
}

var (
	errNoCgroupSubsys   = errors.New("no subsystems listed")
	errCgroupNotMounted = errors.New("hierarchy not mounted")
)

// cgroupV1FsType is the mountinfo fstype of a cgroup v1 hierarchy.
const cgroupV1FsType = "cgroup"

// firstCgroupSubsys returns the subsystem with id 0 (the first row of
// /proc/cgroups, which lists them in id order) and its hierarchy id; 0
// means it is bound to the v2 hierarchy.
func firstCgroupSubsys(file string) (string, int32, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return "", 0, err
	}

	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}

		h, err := strconv.ParseInt(f[1], 10, 32)
		if err != nil {
			return "", 0, fmt.Errorf("bad hierarchy %q: %w", f[1], err)
		}

		return f[0], int32(h), nil
	}

	return "", 0, errNoCgroupSubsys
}

// cgroupMount finds the mount point of a hierarchy in mountinfo: the cgroup2
// mount for hierarchy 0, else the v1 cgroup mount whose options name subsys.
func cgroupMount(file, subsys string, hier int32) (string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}

	for line := range strings.Lines(string(b)) {
		// mount-id parent major:minor root mount-point opts [tags] - fstype source super-opts
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}

		f, g := strings.Fields(pre), strings.Fields(post)
		if len(f) < 5 || len(g) < 3 {
			continue
		}

		switch {
		case hier == 0 && g[0] == "cgroup2":
			return f[4], nil
		case hier != 0 && g[0] == cgroupV1FsType && slices.Contains(strings.Split(g[2], ","), subsys):
			return f[4], nil
		}
	}

	return "", errCgroupNotMounted
}
