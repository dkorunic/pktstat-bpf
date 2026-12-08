# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build System

This project uses [go-task](https://taskfile.dev) (`Taskfile.yml`) as the build orchestrator.

```sh
task build          # fmt + compile (CGO_ENABLED=0, PGO, stripped, version vars injected)
task build-debug    # fmt + compile with race detector (CGO_ENABLED=1)
task lint           # fmt + golangci-lint v2 (timeout 5m)
task lint-nil       # fmt + nilaway
task fmt            # gci + gofumpt + betteralign (Go sources)
task fmt-bpf        # clang-format on bpf/*.c / bpf/*.h (requires clang-format v15+)
task generate       # go generate (recompile eBPF C → Go; requires clang)
task modernize      # gopls modernize -fix -test ./...
task update         # go get -u && go mod tidy
task release        # goreleaser release --clean -p 4
```

Plain `go build` also works for the Go userland (pre-compiled eBPF objects are committed). The default `task` runs `update` then `build`.

## Testing

```sh
GOTMPDIR=/root/tmp go test ./...                       # run all Go unit tests
GOTMPDIR=/root/tmp go test -run TestOSPFTypeName ./... # run a single test
```

Tests live in eight files (`netns_test.go` covers `--mark`/`--netns` parsing, the netns filter and drop-reason names; `metrics_test.go` covers the `--metrics` text format in `formatMetrics`):
- `helpers_test.go` — protocol decoder helpers (`ospfTypeName`, `arpOpName`, `greInnerName`, `tcpFlagsString`, `dnsRcodeName`).
- `main_test.go` — load-time spec patching (`applyMaxEntries`, `applyArpEnabled`, `applyCgrpfsMagic`, `applyAggregateOnly`, `applyFlowFilter`) and BPF map shape assertions, including that the Go filter encodings exactly fill the `filter_*` variables, that `statkey` stays 72 bytes and `statvalue` 24, and that the NAT object's key/value layouts match `tcFlowkey`. These parse the embedded ELF via the `load*` functions, so they run on any OS without a kernel.
- `map_test.go` — per-CPU collapse (including the TCP-flags OR), flowkey derivation, L7 reconciliation, and the RTT / DNS / NAT joins in `annotate`.
- `cgroup_test.go` — cgroup path cache behaviour.
- `output_test.go` — `outputPlain` / `MarshalJSON` formatting for protocols that pack metadata into port fields (ESP/AH SPI, ARP opcode, OSPF type/version, GRE inner protocol/flags), plus `aggregateStats` / `outputAggPlain` coverage for `--aggregate`, and the userland helpers behind `--host/--port/--proto` (`buildFlowFilter`), `--interval` (`flowDeltas`), `--top` (`topRows`), `--exit-over-pps` (`parsePacketRate`) and the LRU-loss warning (`unattributedShare`). There is no flag-init shim: `outputPlain` takes `showProcessInfo` as a parameter rather than reading the flag globals, so it needs no package state. Tests that *do* mutate flag globals (`TestAggregateTotalsOnly`) save and restore them and skip `t.Parallel`.
- `sniff_test.go` — `sniffAppProtoGo`, a byte-for-byte Go mirror of the BPF `sniff_app_proto` C function. `TestSniffAppProtoPositives` / `TestSniffAppProtoNegatives` validate L7 signature matching. Any change to the BPF sniffer must be reflected here.

The eBPF C code has no Go-side tests — it is validated only by the kernel verifier at load time.

## Architecture Overview

pktstat-bpf is a Linux eBPF packet statistics tool with two layers:

**eBPF layer (C, in `bpf/`):**
- `bpf/counter.h` — protocol constants: `ETH_P_*`, `IPPROTO_*`, `PROTO_ARP_FAKE` (254), `PROTO_TCP_RETX` (253), `PROTO_L2_FAKE` (252), `APP_PROTO_*` L7 identifiers (0–13), `L7_PEEK_LEN` (12), `MAX_ENTRIES` (131072). **The `APP_PROTO_*` values must stay in lockstep with the `appProto*` Go constants in `helpers.go`.**
- `bpf/counter_common.h` — shared types and helpers used by all counter programs: `statkey` / `statvalue` / `flowkey` structs; the `pkt_count` map (`BPF_MAP_TYPE_LRU_PERCPU_HASH`) and the flowkey-keyed annotation maps `flow_app_proto`, `flow_rtt`, `flow_dns` (+ `dns_pending`) with their writers (`rtt_store`, `skb_record_srtt`, `dns_track`, `dns_peek`); IPv4-mapped-IPv6 encoding; ARP/ESP/AH/GRE/OSPF parsers; `sniff_app_proto` (pure-logic L7 byte-pattern matcher); `detect_and_cache_l7` (TC/XDP direct packet access path); `detect_and_cache_l7_skb` / `extract_tcp_flowkey_skb` / `sniff_tcp_skb` (KProbe skb path); runtime-patchable globals (`cgrpfs_magic`, `arp_enabled`).
- **L2 rows** (`PROTO_L2_FAKE`): `process_eth` turns every frame that is not IPv4/IPv6 — and malformed ARP — into a row via `l2_key`: MACs in the first 6 bytes of `srcip`/`dstip`, EtherType in `src_port`, or `ETH_P_802_2` with the LLC DSAP in `dst_port`. `--no-arp` still skips ARP entirely. `filter_match` never lets an L2 row through a host/net filter. Go decodes the MACs into `statEntry.SrcMAC`/`DstMAC` in `addStats` and leaves `SrcIP`/`DstIP` zero, so anything keyed on addresses (`flowID`, the `srcip`/`dstip`/`pair` aggregate keys via `endpoint`) must include the MACs.
- `bpf/tc.bpf.c` — TC counter programs: `tc_ingress` and `tc_egress`, one per TCX hook, so each can stamp `statkey.dir`.
- `bpf/xdp.bpf.c` — XDP (ingress only) counter program.
- `bpf/kprobe.bpf.c` — per-process TCP/UDP/ICMP/IP-layer KProbes with PID + CGroup tracking; uses `process_l4_skb` and `sniff_tcp_skb` from `counter_common.h`. Writes `flow_rtt` from the socket (`record_srtt`) and `flow_dns` from the UDP hooks (`dns_track_skb`).
- `bpf/cgroup_skb.bpf.c` — CGroup SKB ingress/egress + `inet_sock_create` / `inet_sock_release` for PID attribution.
- `bpf/drop.bpf.c` — `--drops` mode: `tracepoint/skb/kfree_skb`, parses the dying skb with `drop_parse` and counts it through the normal `update_val`/`pkt_count` path. The statkey `pid` slot carries the `skb_drop_reason` (`addStats` maps it to `statEntry.Reason` when `dropsView`); names come from the kernel's BTF enum at runtime (`loadDropReasons` in `netns.go`). `SKB_CONSUMED` is skipped. Until an IP header is read the key is an L2 row with `skb->protocol` as the EtherType (no MACs), so non-IP and pre-network-header drops are labelled rather than showing as proto 0. Shares `counter_common.h`, so filters, `--aggregate` and thresholds work unchanged; `flow_app_proto` is shrunk to 1 entry at load since nothing writes it.
- `bpf/nat.bpf.c` — `--nat`: kprobe on `nf_nat_manip_pkt` (nf_nat module; CO-RE resolves `nf_conn` from module BTF) writing `nat_xlat` both ways (pre-NAT tuple → post-NAT and back). A separate object so it only loads on request; its `flowkey` copy must keep the `counter_common.h` layout, since Go converts `natFlowkey(tcFlowkey)`. `startNAT` in `probe.go` downgrades any failure to a warning.
- `bpf/cgroup.bpf.c` — raw tracepoint on `cgroup_mkdir` that pushes new cgroup path events to userspace via a perf buffer; shared by KProbes and CGroup modes.

**Userland layer (Go, root package `main`):**
- `gen.go` — `//go:generate` directives invoke `bpf2go` for each `.bpf.c` × {amd64, arm64}, producing `tc_`, `xdp_`, `kprobe_`, `cgroupSkb`, `cgroup`, `drop` and `nat` prefixed `*_{x86,arm64}_bpfel.{go,o}` files. Note: `bpf2go -target amd64` writes files with the `_x86_` suffix.
- `main.go` — entry point; selects capture mode, loads only the eBPF object(s) needed for that mode, wires up links, runs TUI or CLI loop. `loadAndPatchSpec` applies `applyCgrpfsMagic`, `applyMaxEntries`, `applyArpEnabled` uniformly.
- `probe.go` — `startTC`, `startXDP`, `startKProbes`, `startCgroup`, `startCGroupTrace`: attach eBPF programs and gate on `features.HaveProgramType`.
- `map.go` — reads `pkt_count` (prefers `BatchLookup` ≥5.6, falls back to iterator) and `flow_app_proto` and the annotation maps into `flowSnapshot`s (generic over key/value, batch buffers reused; `readFlowMapBatch` / `readFlowMapIter`). `statkeyToFlowkey` builds the 5-tuple `tcFlowkey` from a `tcStatkey` (remapping proto 253→6 for retransmits). `addStats` performs a primary lookup then a reverse-direction fallback for TCP rows when the flow was cached from the opposite kprobe direction.
- `metrics.go` — `--metrics`: `listenMetrics` binds in `run` before any attach (fail fast), `serveMetrics` returns a stop func that `run` defers *after* the objects' `Close` defers so in-flight scrapes drain before maps close. Totals from `total_count`; group series only with `--aggregate-by` (label name = the key).
- `cgroup.go` — `cgroup-id → path` cache populated by walking `/sys/fs/cgroup` and consuming `cgroup_mkdir` perf events.
- `output.go` — `processMap`, sort functions, `outputPlain`/`outputJSON`, bitrate formatting, the `MarshalJSON` override that decodes protocol-packed port fields into named JSON keys, `aggregateStats` and the `aggKeyFuncs` table (adding a key there is all `--aggregate-by` needs), the flow filter, and `flowDeltas` for `--interval`.
- `tui.go` — rivo/tview TUI refreshed on `--refresh` interval. Column `l7` (index 4) shows the `AppProto` field, `dir` is index 5. `tuiState` holds the atomics shared between the input handler and the updater goroutine (sort, grouping, pause, `/` text filter). The grouped view (`a`) reuses the per-flow cell pool, filling the leading cells and blanking the rest.
- `flags.go` — flag parsing via `peterbourgon/ff/v4`; exposes package-level pointers (`useXDP`, `useKProbes`, `useCGroup`, `maxEntries`, `noARP`, …). Validation that would otherwise land in `main` happens here: `--aggregate-by` resolves to `aggregateKeyFn`, `--exit-over` / `--exit-over-pps` parse to `exitOverBps` / `exitOverPPSVal`, and `--host/--port/--proto` compile to `flowFilter`, all failing fast on a typo rather than after the capture window has elapsed. The thresholds and `--aggregate-by` imply `--aggregate`. Flag errors go to stderr (`fatalFlagf`) so they never mix with `--json` output on stdout. Every flag can also be set from a `PKTSTAT_*` environment variable (`ff.WithEnvVarPrefix`).
- `netns.go` — `--netns` parsing (`parseNetnsList`: name, inode or path → inode via `stat`), `/run/netns` name cache (`readNetnsNames`, re-read per map read; PID 1's namespace is labelled `init`), `netnsLabel`, `--mark` parsing, and drop-reason names.
- `types.go` — `statEntry` (per-flow stats, includes `AppProto string`) and `kprobeHook`.
- `helpers.go` — `bytesToAddr`, `protoToString` (with `protoNames` table), `findFirstEtherIface`, protocol-decoder helpers `ospfTypeName`/`arpOpName`/`greInnerName`, and the `appProto*` constants + `appProtoToString` for L7 display.
- `init.go` — version variables (`GitTag`, `GitCommit`, `GitDirty`, `BuildTime`) injected at link time.
- `sniff_test.go` — Go mirror of `sniff_app_proto`; must be kept byte-identical with the BPF C implementation.

### Cross-cutting patterns

- **Canonical map types**. `map.go` reads `pkt_count` using `tcStatkey`/`tcStatvalue` even in XDP/KProbes/CGroup modes. All generated object packages that include `counter_common.h` (tc, xdp, kprobe, cgroupSkb, drop) declare structurally identical Go structs because they all include `bpf/counter_common.h`, so a single iteration path serves every mode. Keep these structs in sync if you ever split the C header.
- **Per-CPU read collapse**. `pkt_count` is `BPF_MAP_TYPE_LRU_PERCPU_HASH`: every lookup returns `possibleCPUs` slots. `sumPerCPUValue` aggregates them — don't read raw slots into a scalar without summing.
- **L7 detection dual implementation**. `sniff_app_proto` in `bpf/counter_common.h` and `sniffAppProtoGo` in `sniff_test.go` must remain byte-identical. The BPF path (TC/XDP) uses `detect_and_cache_l7` with direct packet access; the KProbe path uses `detect_and_cache_l7_skb` + `bpf_probe_read_kernel`. Both write to `flow_app_proto` under `BPF_NOEXIST` — concurrent writers for the same flow always produce the same value so races are harmless.
- **flow_app_proto map**. `BPF_MAP_TYPE_LRU_HASH` (non-per-CPU), keyed by `tcFlowkey` (5-tuple: srcip/dstip/src_port/dst_port/proto + 3-byte explicit pad). `applyMaxEntries` patches it alongside `pkt_count` and `sock_info`. In KProbes mode, L7 is cached from either the send (`tcp_sendmsg`, `ip_local_out`) or receive (`ip_rcv`) path; `addStats` in `map.go` tries the reverse-direction key on a miss to reconcile this.
- **Annotation maps** (`flow_rtt`, `flow_dns`, `nat_xlat`), all `tcFlowkey`-keyed `LRU_HASH`, joined onto rows in `annotate` (`map.go`) with a reverse-key fallback, because each is written in one orientation only:
  - `flow_rtt` — `__u32` srtt µs (`srtt_us >> 3`). KProbes: `record_srtt` in `tcp_sendmsg` entry and `tcp_cleanup_rbuf`. TC/cgroup: `skb_record_srtt` via `bpf_tcp_sock(skb->sk)` after `update_val`; TC ingress has no `skb->sk` (runs before socket lookup), so those rows rely on the reverse fallback. CO-RE-guarded on `BPF_FUNC_tcp_sock` for pre-5.1 cgroup mode. Shrunk to 1 in XDP and drops (`shrinkUnusedMaps`).
  - `flow_dns` — `dnsinfo` (responses, matched, errors, latency sum, last rcode) keyed client→server, decided by **port 53, not direction**: KProbes UDP keys are always remote→local, so a QR-based flip would not line up. Queries park a timestamp in `dns_pending` (fixed 16384, not `--max-entries`-patched). UDP only; KProbes reads linear skb data only.
  - `nat_xlat` — see `bpf/nat.bpf.c`.
  - Gated by `annotate_ok` (aggregate_only + filter), like the L7 cachers.
- **TCP flags**. `statvalue.tcp_flags` (+7-byte pad → 24 bytes) is ORed per CPU by `update_val_flags` and across CPUs by `sumPerCPUValue` (OR, not +). Packet parsers pass it through `pkt_ctx.tcp_flags`; `drop_parse` returns it. KProbes passes 0.
- **pkt_ctx.netns** is stamped into the key by `process_l3` before the L7/DNS hooks run. cgroup mode must therefore look up `sock_info` *before* `process_l3`; it used to fill netns afterwards, which made `--netns` silently disable L7 detection there.
- **listMap is serialized** by `listMapMu`: it fills package-level snapshots (`appProtoSnap`, `rttSnap`, `dnsSnap`, `natSnap`, `netnsNames`) and a `--metrics` scrape can race the CLI/TUI reader.
- **total_count map**. `BPF_MAP_TYPE_PERCPU_ARRAY`, exactly one entry, bumped unconditionally in `update_val`. Being an array it can never evict, so it is the only counter whose byte total stays exact while `pkt_count` (LRU) is shedding entries under flow churn — that eviction undercount is the reason it exists. `applyMaxEntries` deliberately does **not** resize it. Read by `readTotals` in `map.go` with a single `Lookup`, summed across CPUs like `pkt_count`.
- **Load-time BPF variable patching**. Before `LoadAndAssign`, `main.go` rewrites BPF `volatile const` globals via `spec.Variables[...]`:
  - `applyCgrpfsMagic` — selects cgroup-v1 vs v2 code path; verifier folds the unused branch.
  - `applyMaxEntries` — overrides `pkt_count`, `sock_info`, and `flow_app_proto` map sizes from `--max-entries`.
  - `applyArpEnabled` — disables ARP capture in TC/XDP when `--no-arp` is set.
  - `applyAggregateOnly` — set by `--aggregate` (grand total only). Folds away every per-flow write: the `pkt_count` hash update, `detect_and_cache_l7`, `detect_and_cache_l7_skb`, and `sniff_tcp_skb`. **Not** applied for `--aggregate-by`, which needs the per-flow rows to group by and therefore keeps the normal capture path — see `aggregateTotalsOnly()`.
  - `applyFlowFilter` — copies `--host/--port/--proto` (`flowFilterCfg`) into `filter_enabled`, `filter_nets[16]` (pre-masked address/mask pairs in `in6_addr` byte order, IPv4 as mapped `/96+n`), the 65536-bit `filter_ports` and 256-bit `filter_protos` bitmaps. Fatal on a failed `Set`: counting unfiltered traffic would silently mislabel output.
- **Flow filter dual implementation**. BPF `filter_match` (in `counter_common.h`, `noinline`) and Go `flowFilterSpec.match` (in `output.go`) must keep identical semantics: AND across flags, OR within one, ports only for TCP/UDP/TCP-RETX, host matches either end. The BPF side runs at the top of `update_val` — *before* the `total_count` bump — and in both L7 cachers, so `aggregateTotalsOnly()` stays valid with a filter. The userland predicate is still applied to rows as a safety net. Capacities (`FILTER_*` in `counter.h`) must match the Go `filter*` constants; `TestFilterVariableSizesMatchBPF` catches drift.
- **Network namespace**. `statkey.netns` (u32 inode) sits in the last tail padding after `dir`, so the key is still 72 bytes — there is no padding left now. KProbes hooks fill it from the hook's `struct net *`, the socket, or `skb->dev` (`net_inum` / `sk_netns` / `skb_netns`); cgroup mode records it in `sock_info` at `cgroup/sock_create` (creator task's netns), so accepted and pre-existing sockets have none; TC/XDP leave it 0 and `--netns` is rejected there. `--netns` is part of the flow filter (`filter_netns[FILTER_MAX_NETNS]` in BPF, `flowFilterSpec.netns` in Go). `sniff_tcp_skb` sets it too, or a `--netns` filter would block L7 caching. Plain output omits the tool's own namespace (`selfNetns`).
- **`--mark`**. `filter_mark` / `filter_mark_mask` (pre-masked in `parseMark`), checked by `mark_ok` at program entry in `tc_process_packet`, `process_cgroup_skb` and the drops program — before `update_val`, so totals respect it. Rejected with `--xdp` (no skb) and `--kprobes`.
- **Direction**. `statkey.dir` (`DIR_IN`=1 / `DIR_OUT`=2, 0 = unset) sits in the former tail padding, so the key is still 72 bytes. Every `update_val` caller must set it: `process_eth` / `process_cgroup_skb` take it as a parameter, and each kprobe sets it just before `update_val`. It is part of the `pkt_count` key but **not** of `flowkey`, so L7 caching is unaffected.
- **LRU-loss warning**. `readFlows` (CLI) and the TUI updater read `total_count` *before* `pkt_count`, then compare with `unattributedShare` on the *unfiltered* rows. Reading in that order means traffic arriving during the read can only make the flow sum larger, so it can never produce a false loss warning. Keep both the order and the pre-filter input.
- **`--interval` deltas**. Counters are never reset in the kernel; `flowDeltas` subtracts the previous snapshot keyed by `flowID` (includes `Dir`; excludes `AppProto`, which can appear mid-flow). A counter that went *down* means evict-and-recreate and is taken whole.
- **Exit codes**. `main` is a one-line wrapper around `run() int`, so that `os.Exit` is called in exactly one place *after* `run`'s defers have detached links and closed objects — exiting from inside `run` would leave an XDP program bound to the interface. `0` = normal, `2` (`exitThresholdExceeded`) = `--exit-over` tripped, `1` = the counters could not be read. The `1`/`2` split matters: a monitoring script must not confuse an attach failure with a traffic spike. Note the load-time `log.Fatalf` calls in `run` still exit directly, but they all fire before any link is attached.
- **Mode precedence**. When multiple capture-mode flags are passed, `main.go`'s switch picks the first match in order `--drops > --cgroup > --kprobes > --xdp > TC (default)` and logs a warning; it does not error.

## Capture Modes

Five mutually-exclusive modes selected at runtime:

| Flag | Mode | Kernel req |
|------|------|-----------|
| *(default)* | TC (TCX ingress + egress) | ≥6.6 |
| `--xdp` | XDP (ingress only, no egress stats) | ≥5.9 |
| `--kprobes` | KProbes + PID/CGroup tracking | ≥4.10 + BTF |
| `--cgroup <path>` | CGroup SKB + PID tracking | ≥4.10 + BTF |
| `--drops` | `skb:kfree_skb` drops per flow + reason | reasons ≥5.17 |

Notable runtime knobs: `--iface a,b` (multiple TC/XDP interfaces), `--xdp_mode {auto,generic,native,offload}`, `--max-entries N` (overrides BPF map size), `--no-arp` (skips ARP dispatch in TC/XDP), `--aggregate` / `-a` and `--aggregate-by KEY` (totals instead of per-flow rows), `--exit-over BITRATE` / `--exit-over-pps RATE` (threshold check via exit status), `--host/--port/--proto` (userland filters), `--top N`, `--interval D` (periodic delta reports), `--tui` / `-g` (interactive), `--json`, `--timeout`, `--refresh`.

## Code Style & Tooling

- **Formatter chain**: `gci` (import grouping) → `gofumpt` (strict gofmt) → `betteralign` (struct field alignment). Run `task fmt` before committing.
- **Linter**: `golangci-lint` v2 with `default: all` minus the linters listed in `.golangci.yml` (cyclop, depguard, dupl, exhaustruct, exhaustruct_v5, forbidigo, funlen, gochecknoglobals, gocognit, lll, varnamelen, wrapcheck). Run `task lint`. The branch carries ~53 pre-existing warnings that are not expected to grow — measure the delta by stashing your changes and re-running rather than trusting this number. `exhaustruct_v5` is disabled alongside `exhaustruct`: they are the same check, and `default: all` re-enables the v5 name on linter upgrades unless it is listed explicitly.
- **No CGO** in production builds (`CGO_ENABLED=0`, set in `Taskfile.yml`). CGO is only re-enabled for `task build-debug` (race detector).
- **eBPF code generation**: only needed when changing `bpf/*.c` or `bpf/*.h`. Requires a `clang` with a BPF backend, `llvm-strip` on `PATH`, the libbpf headers (`bpf/bpf_helpers.h`, `bpf/bpf_core_read.h`, …), and the arch-specific BTF headers under `contrib/{amd64,arm64}/vmlinux.h` — the latter are **committed to the repo**, not gitignored. After regeneration, commit both `*_bpfel.go` and `*_bpfel.o` for both architectures.
- **Regenerate on Linux.** Apple clang has no BPF backend, and a substitute header set produces objects that differ from the canonical ones even with no source change (verified: an unmodified rebuild shifted `tc_x86_bpfel.o` by 224 bytes, and altered `cgroup_*.o` whose source never changed). The `*_bpfel.go` bindings are byte-stable across toolchains, but the `.o` blobs are not — and nothing validates them until the kernel verifier loads them, so build them where you can actually run them.
- **Modernize**: `task modernize` runs the gopls modernize analyzer with `-fix -test`.
- **`task fmt-bpf` is broken** on machines with clang-format < v15 (the `.clang-format` file uses v15+ subfield syntax). Skip it; `task generate` and `task build` are the meaningful validation gates for BPF C changes.

## eBPF Gotchas

- `process_l4_skb` and `extract_tcp_flowkey_skb` (skb-form parsers in `counter_common.h`) must be `__attribute__((noinline))`. On kernel 6.12 the inlined form trips `R3 !read_ok` verifier errors when called from multi-arg kprobes like `ip_local_out`.
- `detect_and_cache_l7_skb` must also be `__attribute__((noinline))` for the same reason — keep it `noinline` unless re-tested across all supported kernels.
- **L7 sniffing must not rely on linear data alone.** A local socket's TCP payload, and anything crossing a veth (i.e. all container traffic), sits in skb page fragments beyond `data_end`. `detect_and_cache_l7` therefore falls back to `bpf_skb_load_bytes` through the `pkt_ctx` threaded down `process_eth` → `process_l3` → `process_ip4/6` (`skb` is NULL under XDP, folding the fallback away), and KProbes sniffs outbound TCP from the sender's buffer in `tcp_sendmsg` (`sniff_tcp_sendmsg`, `bpf_probe_read_user` on the `iov_iter`, CO-RE-guarded). The peek is bounded by the IP-declared L4 length, not `data_end`, so Ethernet padding is never sniffed. All three cachers share `l7_flowkey` / `l7_store`; a short peek (8–11 bytes, `L7_SHORT_PEEK_LEN`) may cache a positive match but never UNKNOWN.
- `detect_and_cache_l7` (the TC/XDP direct-access path) must be `__attribute__((always_inline))`. Direct packet access pointers (`PTR_TO_PACKET` / `PTR_TO_PACKET_END`) cannot cross BPF-to-BPF call boundaries — the verifier loses their type information when passed as arguments to a `noinline` sub-program.
- `pkt_count` is per-CPU and LRU; iteration via `BPF_MAP_TYPE_LRU_PERCPU_HASH` can return `ebpf.ErrIterationAborted` under churn. `main.go` treats that as a soft error and prints "output may be incomplete".
- **Count what a function did, not what it was asked to do.** TCP sends are counted in the `tcp_sendmsg` *kretprobe* from its return value; the entry kprobe only stashes the socket in `tcp_send_inflight` (LRU, keyed by thread id) and sniffs L7 from the user buffer. Counting the entry `size` charged every `-EAGAIN` retry of a non-blocking socket as a full send (1.4 MB measured as 24 GB). `kprobeHook.ret` selects `link.Kretprobe`, attached with `RetprobeMaxActive` 4096 (via tracefs; the ~2×CPU default dropped returns of threads blocked in `tcp_sendmsg`). The stash holds the built `statkey`, never a `struct sock *`, so a missed entry cannot dereference a freed socket. TCP receives are likewise the advance of `copied_seq` since the previous `tcp_cleanup_rbuf` (`tcp_rcv_seq` map), not its `copied` argument, which is a running total under `MSG_WAITALL` and includes `MSG_PEEK` bytes.
- **A kprobe only fires on calls the compiler kept.** `ip_push_pending_frames` → `ip_send_skb` → `ip_local_out` are all in `ip_output.c` and are inlined there, so kprobes on `ip_send_skb` / `ip_local_out` only see callers from other files (UDP from `udp.c`, tunnels from `ip_tunnel_core.c`) — never ping, raw sockets or kernel ICMP. ICMP sends are therefore counted at `ip_output` / `ip6_output`, which are reached through `dst_output`'s function pointer and cannot be inlined; packets without `skb->sk` (forwarded) are skipped there. `ip{,6}_local_out` count only ESP/AH/GRE/OSPF (`process_l4_skb(..., icmp_only=false)`), so nothing is counted twice. Verify a new send hook with `bpftool prog show` run counts (`kernel.bpf_stats_enabled=1`) before trusting it.
- **Do not credit softirq work to the current task.** `ip_rcv`, `ipv6_rcv`, `icmp_rcv` and `icmpv6_rcv` run in softirq on whatever task the CPU interrupted, so they record no pid/comm/cgroup. Send hooks use `attribute_sender` (in `kprobe.bpf.c`), which credits the current task only when `skb->sk` is a userspace socket (not `sk_kern_sock`): kernel echo replies, ICMP errors and forwarded tunnel traffic stay unattributed.
- **Never trust `skb->protocol` in a send-side kprobe.** At `ip_send_skb` / `ip_local_out` entry it is still 0 for IPv4 (`ip_output` sets it later), and for a tunnel it holds the *inner* protocol. The kprobe parsers (`process_l4_skb`, `extract_tcp_flowkey_skb`, `process_udp_send`) therefore take the address family as an `eth_proto` argument from the hook; only receive hooks (`skb_consume_udp`) pass `skb->protocol`. Likewise the IP length fields are not filled in yet at `ip{,6}_local_out` entry — `process_l4_skb` falls back to `skb->len`.
- **No bitwise loops over packet bytes.** BPF has no conditional move, so a "branchless" `poly & -(crc & 1)` is lowered to a jump; the 64 of them in an unrolled CRC-16 defeated state pruning and pushed TC, XDP and KProbes past the 1M-instruction verifier budget. `dnp3_crc` is a nibble table (`dnp3_crc_nib`) for that reason — lookups indexed by `& 0xF` add no paths. Mirror any such table in Go and pin it with a catalogue check value (`TestDNP3CRCCheckValue`).
- **`bpf_tcp_sock` also accepts the per-netns TCP control socket** (`net->ipv4.tcp_sk`, which sends RSTs and TIME_WAIT ACKs for other connections): it is a full `IPPROTO_TCP` sock, but `SOCK_RAW`, and its `srtt_us` is junk shared by every flow it touches. `skb_record_srtt` requires `bpf_sk_fullsock(sk)->type == SOCK_STREAM`. Note `skb->sk` can survive a veth crossing, so TC *ingress* sees it too.
- `decode_l4_meta` (KProbes) and `parse_esp`/`parse_ah`/`parse_gre`/`parse_ospf` (TC/XDP/cgroup) must produce identical port-slot encodings for ESP/AH/GRE/OSPF.
- `flow_app_proto` is `BPF_MAP_TYPE_LRU_HASH` (non-per-CPU). Its `tcFlowkey` has an explicit 3-byte `_pad` field — the kernel compares map keys byte-for-byte, so the pad must always be zero. Go struct literals leave unset fields at zero; be careful with any manual key construction.
- XDP detaches may reset the NIC on exit on some drivers — README recommends running under `screen`/`tmux`. Don't expect a clean interface state if you Ctrl-C during high traffic.
- `bpf2go -target amd64` writes `*_x86_bpfel.{go,o}`, not `*_amd64_bpfel.*`. The `gen.go` directives and produced filenames are the source of truth.
