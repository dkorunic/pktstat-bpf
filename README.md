# pktstat-bpf

[![GitHub license](https://img.shields.io/github/license/dkorunic/pktstat-bpf)](https://github.com/dkorunic/pktstat-bpf/blob/master/LICENSE)
[![GitHub release](https://img.shields.io/github/release/dkorunic/pktstat-bpf)](https://github.com/dkorunic/pktstat-bpf/releases/latest)

![](gopher.png)

## About

eBPF replacement for libpcap-based [pktstat](https://github.com/dleonard0/pktstat). Per-flow byte, packet and bitrate counters are kept in kernel maps, so capture keeps up with millions of packets per second, including DoS floods that make pcap drop. Userland is pure Go on [cilium/ebpf](https://github.com/cilium/ebpf). The eBPF programs are in [bpf/](bpf/).

Counted protocols: TCP, UDP, SCTP, ICMPv4/v6, IGMP, ARP, ESP, AH, GRE, OSPF. Every other Ethernet frame becomes an `L2` row (MACs + EtherType).

L7 detection: HTTP, TLS, QUIC, SSH, RDP, PostgreSQL, MySQL, Redis, MongoDB, Kafka, SMB, Kerberos, MQTT, WireGuard, Memcached, ISO-TSAP (S7comm, MMS), DNP3, OPC UA, IEC 60870-5-104.

| Mode | Flag | Hook | Ingress | Egress | Process info | Kernel |
| --- | --- | --- | --- | --- | --- | --- |
| TC (default) | | TCX ingress/egress | ✓ | ✓ | egress cgroup | 6.6 |
| XDP | `--xdp` | XDP link | ✓ | ✗ | ✗ | 5.9 |
| KProbes | `--kprobes` | kprobes on the socket and IP layers | ✓ | ✓ | PID, command, cgroup | 5.4 + BTF |
| cgroup | `--cgroup PATH` | `cgroup_skb` + `cgroup/sock_create` | ✓ | ✓ | PID, command (sockets created while running) | 5.4 + BTF, cgroup v2 |
| Drops | `--drops` | `skb:kfree_skb` | dropped packets, per drop reason | | | 5.4; reasons 5.17 |

KProbes covers TCP, UDP, ICMP, ESP/AH/GRE/OSPF for every container and namespace on the host, at the highest per-packet cost. If more than one mode flag is given, the first wins in the order `--drops`, `--cgroup`, `--kprobes`, `--xdp`.

![Demo](demo.gif)

## Talks

[Slides](https://dkorunic.net/pdf/Korunic_eBPF.pdf).

- eBPF overview (35 min): [![DORS/CLUC 2025: eBPF](https://img.youtube.com/vi/m8dbesXHOU4/0.jpg)](https://youtu.be/m8dbesXHOU4)
- eBPF deep dive (~45 min, Croatian): [![DEEP 2024: eBPF](https://img.youtube.com/vi/9mQ03Cpfq_g/0.jpg)](https://youtu.be/9mQ03Cpfq_g)
- eBPF in production, caveats ([slides](https://dkorunic.net/pdf/Korunic_eBPF2.pdf))

## Requirements

- Root, a BTF-enabled kernel, at least 5.2 (load-time settings live in a `.rodata` map). Per-mode floors are in the table above.
- BPF JIT enabled: `sysctl -w net.core.bpf_jit_enable=1` (default on most distributions).
- XDP: native or offloaded mode needs driver or NIC support; otherwise generic XDP is used, which performs about like TC. Driver lists: [xdp-project](https://github.com/xdp-project/xdp-project/blob/master/areas/drivers/README.org), [bcc](https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md#xdp). Detaching may reset the NIC: run under `screen`/`tmux`.
- SELinux on 5.6–5.13 without [this fix](https://github.com/torvalds/linux/commit/ff40e51043af63715ab413995ff46996ecf9583f) audits every kernel-memory read. KProbes and drops make one per packet, which can fill the audit backlog until the OOM killer runs ([same pwru issue](https://github.com/cilium/pwru/blob/main/KNOWN_ISSUES.md)). Use TC, XDP or cgroup there.
- `--bpf-stats` needs 5.8. `--nat` needs the `nf_nat` module. Both warn and continue without the feature.
- Before 5.10 (or when the verifier rejects the program as too large) the TC/XDP/cgroup programs load without the newer L7 signatures (MySQL, Redis, Kafka, MongoDB, SMB, Kerberos) and without tunnel decoding, with a warning.

### Tested kernels

[bpfcompat](https://github.com/Kernel-Guard/bpfcompat) v0.3.7, distribution cloud images under QEMU/KVM, static binary. Each mode ran for 2 s: ✓ means every program loaded and attached. `KProbes+` = `--kprobes --resolve --nat --bpf-stats`. XDP ran in generic mode; cgroup mode attached to the v2 root.

| Distribution        | Kernel                      | TC  | XDP | KProbes | Cgroup | Drops | KProbes+ |
| ------------------- | --------------------------- | --- | --- | ------- | ------ | ----- | -------- |
| Ubuntu 16.04        | 4.4.0-210-generic           | ✗¹  | ✗¹  | ✗¹      | ✗¹     | ✗¹    | ✗¹       |
| Ubuntu 18.04        | 4.15.0-212-generic          | ✗¹  | ✗¹  | ✗¹      | ✗¹     | ✗¹    | ✗¹       |
| Rocky Linux 8       | 4.18.0-553.el8_10           | ✗²  | ✓   | ✓       | ✗⁴     | ✓     | ✓        |
| Ubuntu 20.04        | 5.4.0-216-generic           | ✗²  | ✗³  | ✓       | ✓⁵     | ✓     | ✓        |
| Ubuntu 20.10        | 5.8.0-63-generic            | ✗²  | ✗³  | ✓       | ✓      | ✓     | ✓        |
| Debian 11           | 5.10.0-46-cloud             | ✗²  | ✓   | ✓       | ✓      | ✓     | ✓        |
| Amazon Linux 2      | 5.10.260-259.1054.amzn2     | ✗²  | ✓   | ✓       | ✗⁴     | ✓     | ✓        |
| Rocky Linux 9       | 5.14.0-741.22.1.el9_9       | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |
| Ubuntu 22.04        | 5.15.0-186-generic          | ✗²  | ✓   | ✓       | ✓      | ✓     | ✓        |
| Debian 12           | 6.1.0-57-cloud              | ✗²  | ✓   | ✓       | ✓      | ✓     | ✓        |
| Amazon Linux 2023   | 6.1.176-223.369.amzn2023    | ✗²  | ✓   | ✓       | ✓      | ✓     | ✓        |
| openSUSE Leap 15.6  | 6.4.0-150600.23.100-default | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |
| Ubuntu 23.10        | 6.5.0-44-generic            | ✗²  | ✓   | ✓       | ✓      | ✓     | ✓        |
| Ubuntu 24.04        | 6.8.0-147-generic           | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |
| Ubuntu 24.10        | 6.11.0-29-generic           | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |
| Debian 13           | 6.12.121+deb13-cloud        | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |
| Rocky Linux 10      | 6.12.0-264.16.1.el10_3      | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |
| Ubuntu 25.04        | 6.14.0-37-generic           | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |
| Ubuntu 25.10        | 6.17.0-40-generic           | ✓   | ✓   | ✓       | ✓      | ✓     | ✓        |

1. No `.rodata` maps before 5.2.
2. No TCX before 6.6 (RHEL 9 and SUSE 15 SP6 backport it).
3. No XDP `bpf_link` before 5.9 (RHEL 8 backports it).
4. cgroup v1 only; cgroup mode needs a v2 hierarchy.
5. 5.4 cgroup programs lack `bpf_get_current_task` / `bpf_get_socket_cookie`: no PID, command or netns. No `cgroup/sock_release` before 5.9, so closed sockets age out of the PID table by LRU.

Oracle Linux 9 UEK7 was in the matrix; bpfcompat could not boot it.

## Byte and packet accounting

Numbers are not comparable across modes; each counts at a different layer.

| Mode | `bytes` per event | `packets` = one per |
| --- | --- | --- |
| XDP | frame length, L2 up, no FCS | NIC frame (before GRO) |
| TC | `skb->len`, L2 up | skb: GRO super-frames on ingress, pre-GSO skbs on egress |
| cgroup | `skb->len`, L3 up (~14 B/packet below TC) | skb (as TC) |
| KProbes TCP | payload: `tcp_sendmsg`/`tcp_sendpage` return value; receive-queue (`copied_seq`) advance | send/read call, not segment |
| KProbes UDP | payload both ways | datagram |
| KProbes ICMP, ESP/AH/GRE/OSPF | IP payload (L4 header + data) | skb |
| KProbes TCP retransmit | bytes resent (`tcp:tcp_retransmit_skb`), proto `TCP-RETX`; equals `bytes_retrans` | retransmission |
| Drops | `skb->len` of the dropped skb | dropped skb |

Rule of thumb: XDP/TC match NIC counters, cgroup is L3, KProbes is application payload. Kernel TLS sends (`tcp_sendmsg_locked`) and SCTP sends are invisible to KProbes.

Direction (`dir`: `in`/`out`) comes from the hook: TC ingress/egress program, `cgroup_skb/{ingress,egress}`, XDP always `in`. KProbes: receive hooks (`tcp_cleanup_rbuf`, `skb_consume_udp`, `icmp{,v6}_rcv`, `ip{,v6}_rcv`) are `in`; send hooks (`tcp_sendmsg`, `tcp_sendpage`, `tcp_retransmit_skb`, `ip{,6}_send_skb`, `ip{,6}_output`, `ip{,6}_local_out`) are `out`. KProbes UDP rows are always keyed remote → local, so `dir` alone separates send from receive.

## Usage

```
NAME
  pktstat-bpf

FLAGS
  -?, --help                   display help
  -j, --json                   if true, output in JSON format
  -c, --cgroup STRING          the path to a CGroup V2 to measure statistics on
  -x, --xdp                    if true, use XDP instead of TC (this disables egress statistics)
  -k, --kprobes                if true, use KProbes for per-process TCP/UDP/ICMP statistics
  -g, --tui                    if true, enable TUI
      --drops                  count dropped packets per flow and kernel drop reason instead of traffic
      --version                display program version
  -i, --iface STRING           interface(s) to read from, comma-separated (TC/XDP) (default: eth0)
      --xdp_mode STRING        XDP attach mode (auto, generic, native or offload; native and offload require NIC driver support) (default: auto)
  -r, --refresh DURATION       refresh interval in TUI (default: 1s)
  -t, --timeout DURATION       timeout for packet capture in CLI (0 = run until interrupted) (default: 10m0s)
      --interval DURATION      in CLI, print per-interval deltas every DURATION instead of one report at exit (0 = disabled) (default: 0s)
      --max-entries UINT       override the size of the per-flow BPF maps (pkt_count, flow_app_proto, sock_info and the annotation maps; 0 = compile-time default) (default: 0)
      --top UINT               show only the top N rows (0 = all) (default: 0)
      --no-arp                 disable ARP capture in TC/XDP modes (skips parse_arp dispatch)
  -a, --aggregate              if true, output aggregate totals instead of per-flow rows
      --aggregate-by STRING    aggregate grouped by a key (implies --aggregate); one of: cgroup, comm, connfail, container, dir, dnsrcode, dsthost, dstip, dstnet, dstnetname, dstport, iface, l7, netnamepair, netns, pair, pid, pod, proto, reason, service, srchost, srcip, srcnet, srcnetname, srcport, tcpflags
      --exit-over STRING       exit with status 2 if the aggregate bitrate exceeds this threshold, e.g. 100Mbps (implies --aggregate)
      --exit-over-pps STRING   exit with status 2 if the aggregate packet rate exceeds this threshold, e.g. 50k (implies --aggregate)
      --host STRING            only show flows whose source or destination is in these comma-separated IPs/CIDRs
      --port STRING            only show TCP/UDP/SCTP flows whose source or destination port is in this comma-separated list of ports and ranges (e.g. 53,8000-8100)
      --proto STRING           only show flows of these comma-separated protocols, e.g. tcp,udp,icmpv4
      --netns STRING           only count these comma-separated network namespaces: /run/netns names, inode numbers or /proc/PID/ns/net paths (--kprobes, --cgroup, --drops)
      --netnames STRING        name address ranges from FILE (lines of "name cidr [cidr...]") for the srcnetname, dstnetname and netnamepair aggregate keys
      --community-id           add each flow's Community ID (as Zeek, Suricata and Elastic compute it) to the output
      --tls                    show the TLS version and cipher each flow negotiated, and its ALPN protocol up to TLS 1.2, from the ServerHello
      --resolve                name hosts from the DNS answers and TLS SNI seen in the captured traffic (no lookups are made)
      --bpf-stats              report the run time of pktstat-bpf's own eBPF programs at exit and under --metrics (kernel 5.8+)
      --nat                    annotate flows with their NAT translation (kprobe on nf_nat_manip_pkt; needs the nf_nat module)
      --metrics STRING         serve Prometheus metrics at http://ADDR/metrics, e.g. :9090 (per-group series with --aggregate-by)
      --mark STRING            only count packets whose skb mark matches MARK[/MASK] (TC, --cgroup, --drops)
```

Every flag can also come from `PKTSTAT_<LONG_NAME>` (upper case, `-` → `_`), e.g. `PKTSTAT_MAX_ENTRIES=262144`. The command line wins.

- `--iface a,b`: TC/XDP on several interfaces; rows carry `iface`.
- `--timeout 0`: run until SIGINT/SIGTERM.
- `--max-entries`: raise it when the LRU flow map evicts. pktstat-bpf warns when over 1% of the bytes in the eviction-proof grand total belong to no row.
- `--no-arp`: skip ARP in TC/XDP.

### Filters

`--host` (IPs/CIDRs, either end, ≤16), `--port` (ports and ranges, TCP/UDP/SCTP only), `--proto` (output names, case-insensitive; `tcp` includes `TCP-RETX`). OR within a flag, AND across flags. They are compiled into the eBPF programs, so filtered traffic never takes map entries and is excluded from totals.

`--netns` (≤8; `/run/netns` name, inode or `/proc/PID/ns/net`): KProbes, cgroup and drops only. `--mark MARK[/MASK]`: TC, cgroup and drops; iptables semantics `(mark & MASK) == MARK`, and MARK bits outside MASK are rejected.

```shell
pktstat-bpf --host 10.0.0.0/8 --port 5432 --proto tcp
```

### Per-flow annotations

Fields are omitted when absent; JSON names are in parentheses.

| Annotation | Modes | Notes |
| --- | --- | --- |
| TCP flags (`tcpFlags`) | TC, XDP, cgroup, drops | OR of flags seen. `SYN` only = handshake never completed. |
| Smoothed RTT (`srttUs`) | KProbes, cgroup, TC | Latest `tcp_sock.srtt_us`, not an average. TC ingress takes it from the egress row. Values >60 s discarded. |
| Connect time (`connectUs`) | KProbes | `SYN_SENT` → `ESTABLISHED`, SYN retransmits included. Locally opened connections only. |
| TTL range, DSCP, ECN (`ttlMin`, `ttlMax`, `dscp`, `ecn`) | TC, XDP, cgroup | DSCP ORed; `ecn`: `ECT` or `CE`. |
| TLS (`tlsVersion`, `tlsCipher`, `alpn`) | TC, XDP, cgroup, KProbes; `--tls` | From the ServerHello. ALPN only up to TLS 1.2. |
| Tunnel (`innerSrcIp`, …, `innerProto`, `vni`) | TC, XDP, cgroup | VXLAN 4789 / Geneve 6081. Inner flow of the outer flow's first packet. |
| Host names (`srcHost`, `dstHost`) | TC, XDP, cgroup, KProbes; `--resolve` | Learned from DNS A/AAAA answers (UDP, first 512 B) and TLS SNI seen on the wire. No lookups. A ClientHello split across segments is followed through in-order pieces of ≤2048 B. |
| DNS (`dnsRcode`, `dnsResponses`, `dnsErrors`, `dnsLatencyUs`) | all but drops | UDP port 53. Latency needs both directions (not XDP). |
| NAT (`natSrcIp`, `natDstIp`, `natSrcPort`, `natDstPort`) | all; `--nat` | Kprobe on `nf_nat_manip_pkt`. TCP/UDP. Not IPVS. |
| Network names (`srcNetName`, `dstNetName`) | all; `--netnames FILE` | Lines `name cidr [cidr...]`, longest prefix wins. |
| Community ID (`communityId`) | all; `--community-id` | [v1](https://github.com/corelight/community-id-spec), the same value Zeek, Suricata and Elastic compute. Not for ARP. |
| Egress cgroup (`cgroup`) | TC | `bpf_skb_cgroup_id` of the sending socket. cgroup v2. Root cgroup is blanked. |
| Namespace (`netns`) | KProbes, cgroup, drops | `/run/netns` name, `init`, or inode. Hidden for the tool's own namespace. Host↔container traffic shows twice under KProbes, once per namespace. |
| Interface (`iface`) | TC, XDP | Plain output shows it only with several `--iface`. |
| First/last seen (`firstSeen`, `lastSeen`, `idleSec`, `flowBitrate`) | all | `flowBitrate` is over the flow's own active span; `bitrate` is over the whole run. |
| Role (`role`) | all | `client`/`server` of the source end. Exact for KProbes TCP (from the handshake), otherwise ephemeral-port and fan-in heuristics. |
| Connection failure (`connFail`) | KProbes | `refused`, `timeout`, `host-unreachable`, `net-unreachable`, `reset`, `aborted`. Failed connects get a zero-packet row. |
| Drop reason (`reason`) | drops | Kernel `skb_drop_reason` names, read from BTF. `unknown` before 5.17. |

Special port-field encodings: ESP/AH show the SPI; ARP the opcode; GRE the inner protocol and flags; OSPF the message type; IGMP `type: query|report|leave, vN` (`igmpType`, `igmpVersion`). L2 rows show MACs and `type` (EtherType name or hex, `LLC/<DSAP>` for 802.3; JSON `srcMac`, `dstMac`, `l2Type`). `--proto l2` selects them, and `--host` never matches them.

User-controlled text (process names, cgroup paths) is shown with non-printable bytes escaped as `\xNN`.

### Half-open TCP

Rows with SYN but no ACK are grouped by source (≥20: scan) and target `ip:port` (≥20: SYN flood) and reported on stderr and in the TUI status line. Needs TCP flags, so not KProbes.

```
Warning: half-open TCP flows: scan from 10.99.0.2 (40 flows, 40 targets on 1 host)
```

### Aggregation

`--aggregate` (`-a`) prints one total. It flips a load-time constant so the programs skip every per-flow write and only bump a per-CPU array, which is faster and exact under LRU eviction. No `flows` field.

`--aggregate-by KEY` groups per-flow rows in userspace, so the LRU caveat applies. Rows without the key go under `unknown`. `pod` and `container` are parsed from cgroup paths (systemd/cgroupfs drivers; containerd, CRI-O, Docker). `srcnet`/`dstnet` are /24 and /64. `service` is the server end (`10.0.0.1:443/TCP`), with retransmits folded in. `netnamepair` is direction-independent.

```shell
pktstat-bpf --cgroup /sys/fs/cgroup/mygroup --timeout 5s --aggregate --json
# [{"bytes":12345678,"packets":4711,"bitrate":19753084.8,"pps":942.2}]
pktstat-bpf --kprobes --timeout 5s --aggregate-by comm
# key: curl, bitrate: 6.00 Kbps, pps: 7.00, packets: 7, bytes: 750, flows: 2
```

JSON output is always an array.

### Intervals

`--interval D` prints deltas every D instead of one report at exit (JSON Lines, each row with `time`; plain output has a `--- <RFC 3339> ---` header). Idle flows are omitted. A final partial interval is printed only if it covers at least half of D. Kernel counters are never reset; deltas are computed in userspace, and a counter that went down (evicted and recreated flow) counts whole. Combine with `--timeout 0`.

### Thresholds and exit codes

`--exit-over RATE` (`100Mbps`, `1.5 Gbps`, `2G`, bare bits/s) and `--exit-over-pps RATE` (`50000`, `50k`, `1.5M`, `50kpps`) imply `--aggregate`. With `--aggregate-by` they trip if any group exceeds the limit. With `--interval`, the first interval over the limit ends the run. `--top` does not hide a group from the check.

| Exit | Meaning |
| --- | --- |
| 0 | under threshold / normal |
| 1 | failure (flags, attach, unreadable counters) |
| 2 | threshold exceeded |

```shell
pktstat-bpf --cgroup /sys/fs/cgroup/mygroup --timeout 5s --exit-over 100Mbps || alert
pktstat-bpf --drops --netns web --exit-over-pps 100 --timeout 10s
```

### TUI

`--tui` (`-g`). `--aggregate-by` picks the starting view; `--top` and the filters apply.

| Key | Action |
| --- | --- |
| `↑`/`k`, `↓`/`j` | move |
| `0`–`6` | sort by bitrate, packets, bytes, source, destination, protocol, L7 |
| `a` | cycle grouped views, then back to flows |
| `/` | substring filter (`Enter` apply, `Esc` clear) |
| `p` | pause |
| `r` | redraw, jump to top |
| `q`/`x` | quit |

### Prometheus

`--metrics ADDR` serves `/metrics` alongside the CLI or TUI. The port is bound before any program is attached.

| Metric | Type | Notes |
| --- | --- | --- |
| `pktstat_bytes_total`, `pktstat_packets_total` | counter | eviction-proof grand total |
| `pktstat_group_bytes_total{KEY}`, `pktstat_group_packets_total{KEY}` | counter | with `--aggregate-by`; monotonic across eviction |
| `pktstat_group_flows{KEY}` | gauge | flows per group |
| `pktstat_bpf_prog_runs_total{prog}`, `pktstat_bpf_prog_run_seconds_total{prog}` | counter | `--bpf-stats` |
| `pktstat_resolve_events_lost_total` | counter | `--resolve`/`--tls` events lost to a full perf buffer |

```shell
pktstat-bpf --kprobes --timeout 0 --metrics :9090 --aggregate-by comm > /dev/null
```

`--bpf-stats` also prints per-program runs and run time at exit (`BPF_ENABLE_STATS`). While it is on, the kernel times every BPF program on the host.
