# pktstat-bpf

[![GitHub license](https://img.shields.io/github/license/dkorunic/pktstat-bpf)](https://github.com/dkorunic/pktstat-bpf/blob/master/LICENSE)
[![GitHub release](https://img.shields.io/github/release/dkorunic/pktstat-bpf)](https://github.com/dkorunic/pktstat-bpf/releases/latest)

![](gopher.png)

## About

pktstat-bpf is a lightweight replacement for the ncurses/libpcap-based [pktstat](https://github.com/dleonard0/pktstat), powered by Linux eBPF ([extended Berkeley Packet Filter](https://prototype-kernel.readthedocs.io/en/latest/bpf/)). It can gather packet statistics even under **very high traffic volumes** — typically several million packets per second on an average server. In high-volume scenarios such as DoS attacks, traditional packet capture solutions often become unreliable due to packet loss; eBPF-based capture is a more robust alternative.

At the end of execution, the program displays per-IP and per-protocol statistics — including L7 protocol identification for HTTP, TLS, QUIC, SSH, RDP, PostgreSQL, MySQL, Redis, MongoDB, Kafka, SMB, Kerberos, MQTT, WireGuard, and Memcached, plus the industrial protocols ISO-TSAP (S7comm, IEC 61850 MMS), DNP3, OPC UA and IEC 60870-5-104 — sorted by per-connection bitrate, packet count, and (source IP:port, destination IP:port) tuples.

The program consists of [eBPF code written in C](bpf/) and a pure-Go userland component that parses and displays final IP/port/protocol/bitrate statistics. The Go component uses the [cilium/ebpf](https://github.com/cilium/ebpf) library to load and run the eBPF program and to interact with the eBPF map.

By default, the eBPF component uses **TC** (Traffic Control) eBPF hooks with TCX attaching, requiring at minimum Linux kernel **v6.6**, and collects both ingress and egress traffic statistics for TCP, UDP, SCTP, ICMPv4, ICMPv6, IGMP, ARP, IPSEC (ESP and AH), GRE, and OSPF. Egress traffic that a local process sent also carries its cgroup, so per-container egress is visible without KProbes. Every other Ethernet frame (LLDP, STP, PROFINET, MPLS, PPPoE, LACP, …) is counted too, as an `L2` row keyed by source/destination MAC and EtherType. It can also switch to the faster [XDP](https://github.com/xdp-project/xdp-tutorial) (eXpress Data Path) hook at the cost of **losing egress statistics**, since XDP operates only in the ingress path. XDP mode requires at minimum Linux kernel **v5.9**, which added XDP links. Some distributions (notably Red Hat Enterprise Linux) have backported XDP/TC patches, so the eBPF program may work on older kernels as well (see Requirements for details).

Alternatively, the tool can use **KProbes** to monitor TCP, UDP, ICMPv4, and ICMPv6 traffic across all containers, Kubernetes pods, NAT translations, and forwarded flows. In this mode, it also displays the process ID, process name, and cgroup path for traffic sent or delivered to a userspace application. KProbes operate closest to userspace and therefore have the highest overhead, but they provide uniquely useful process-level visibility. The hard dependency for KProbes is a [BTF-enabled](https://docs.ebpf.io/concepts/btf/) kernel. The program resolves kernel-level cgroup IDs to cgroup paths (under `/sys/fs/cgroup`) by scanning the cgroup filesystem and consuming kernel cgroup mkdir events via [dedicated eBPF code](bpf/cgroup.bpf.c).

It is also possible to monitor a specific **cgroup** directly, with full support for both ingress and egress traffic. You can monitor all traffic by attaching to the root cgroup (e.g. `/sys/fs/cgroup`). Process tracking is available in cgroup mode, but only for traffic whose socket creation was observed by pktstat-bpf.
![Demo](demo.gif)

## Architecture

The diagram below sketches the two layers of pktstat-bpf. The Go userland (built on [cilium/ebpf](https://github.com/cilium/ebpf)) selects one of four mutually-exclusive capture modes, patches load-time constants on the corresponding BPF spec (`cgrpfs_magic`, `arp_enabled`, map `MaxEntries`), attaches the program(s) to the right kernel surface, and then reads data back through two BPF maps: `pkt_count` (per-CPU LRU hash of per-flow counters) and `flow_app_proto` (non-per-CPU LRU hash of L7 protocol labels keyed by 5-tuple). Every `bpf/*.c` program `#include`s `bpf/counter_common.h`, which is where `statkey` / `statvalue` / `flowkey`, both maps, `sniff_app_proto`, and the protocol parsers live — that shared header is what lets `map.go` consume every mode through a single type.

```mermaid
flowchart TB

  subgraph user["Userland (Go, package main)"]
    direction LR
    mainEntry["<b>main.go</b><br/>mode select &amp; load<br/>cgroup &gt; kprobes &gt; xdp &gt; tc<br/>applies load-time patches:<br/>cgrpfs_magic / arp_enabled / map MaxEntries"]
    probe["<b>probe.go</b><br/>startTC / startXDP / startKProbes<br/>startCgroup / startCGroupTrace"]
    mapr["<b>map.go</b><br/>BatchLookup + iterator fallback<br/>sumPerCPUValue · commIntern<br/>readFlowAppProto[Batch] · statkeyToFlowkey"]
    cgrouply["<b>cgroup.go</b><br/>cgroup-id &#8594; path cache<br/>perf reader + /sys/fs/cgroup walk"]
    output["<b>output.go</b><br/>processMap, sorters<br/>JSON / Plain<br/>decodes ARP/ESP/AH/GRE/OSPF"]
    tui["<b>tui.go</b><br/>rivo/tview interactive<br/>--refresh, sort keys 0..4"]
  end

  subgraph maps["BPF maps &#8212; kernel &#8596; userland surface"]
    direction LR
    pktcnt[("<b>pkt_count</b><br/>LRU_PERCPU_HASH<br/>statkey &#8594; statvalue<br/>per-CPU; summed on read")]
    flowproto[("<b>flow_app_proto</b><br/>LRU_HASH<br/>flowkey &#8594; uint8<br/>non-per-CPU; L7 label per 5-tuple")]
    sockinfo[("<b>sock_info</b><br/>cookie &#8594; {pid, comm}<br/>cgroup_skb mode only")]
    perf[("<b>cgroup_events</b><br/>PERF_EVENT_ARRAY<br/>cgroup_mkdir events")]
  end

  subgraph ebpf["eBPF programs (bpf/*.c, embedded via bpf2go)"]
    direction TB
    common["<b>counter_common.h</b> &#8212; shared parser core<br/>statkey / statvalue / flowkey<br/>pkt_count (PERCPU LRU) + flow_app_proto (LRU) maps<br/>sniff_app_proto · detect_and_cache_l7 (always_inline)<br/>detect_and_cache_l7_skb / extract_tcp_flowkey_skb (noinline)<br/>process_eth &#8594; process_ip4 / process_ip6<br/>parse_arp / parse_esp / parse_ah / parse_gre / parse_ospf<br/>process_l4_skb (noinline) · VLAN/QinQ unwrap<br/>load-time consts: cgrpfs_magic, arp_enabled,<br/>aggregate_only, filter_* (flow filter)"]
    tc["<b>tc.bpf.c</b><br/>tc_ingress + tc_egress (TCX)<br/>kernel &#8805; 6.6"]
    xdp["<b>xdp.bpf.c</b><br/>ingress only<br/>kernel &#8805; 5.9"]
    kprobe["<b>kprobe.bpf.c</b><br/>14 kprobes<br/>(TCP / UDP / ICMP / IP)<br/>PID + cgroup attribution"]
    cskb["<b>cgroup_skb.bpf.c</b><br/>cgroup_skb ingress/egress<br/>sock_create / sock_release"]
    ctrace["<b>cgroup.bpf.c</b><br/>raw_tracepoint/cgroup_mkdir"]
    tc -.- common
    xdp -.- common
    kprobe -.- common
    cskb -.- common
  end

  subgraph kernel["Kernel attach surfaces"]
    direction LR
    nic{{"NIC RX / TX path<br/>(driver, XDP, TC qdisc)"}}
    l4fns{{"Kernel L4 / IP funcs<br/>tcp_sendmsg, tcp_sendpage, tcp_cleanup_rbuf,<br/>tcp:tcp_retransmit_skb,<br/>ip{6}_send_skb, skb_consume_udp,<br/>__icmp_send, icmp{v6}_rcv,<br/>ip{6}_local_out, ip{v6}_rcv"}}
    inet_sk{{"inet_sock_create<br/>inet_sock_release"}}
    cg_mk{{"cgroup_mkdir<br/>raw tracepoint"}}
  end

  mainEntry --> probe
  mainEntry -.->|"load-time patch via spec.Variables"| common

  probe -->|"AttachTCX"| tc
  probe -->|"AttachXDP"| xdp
  probe -->|"link.Kprobe &#215; 14"| kprobe
  probe -->|"AttachCgroup"| cskb
  probe -->|"AttachRawTracepoint"| ctrace

  tc --> nic
  xdp --> nic
  kprobe --> l4fns
  cskb --> inet_sk
  cskb --> nic
  ctrace --> cg_mk

  common ==>|"update_val (per-CPU)"| pktcnt
  common ==>|"detect_and_cache_l7[_skb]"| flowproto
  cskb ==>|"cookie write"| sockinfo
  ctrace ==>|"perf_event_output"| perf

  pktcnt ==>|"BatchLookup + sum"| mapr
  flowproto ==>|"readFlowAppProto[Batch]"| mapr
  perf ==>|"perf reader"| cgrouply

  mapr --> output
  mapr --> tui
  cgrouply -.->|"id &#8594; path"| output
  cgrouply -.-> tui

  classDef goNode fill:#d6e9f9,stroke:#4a78b5,color:#0a2a52
  classDef mapNode fill:#fde2c8,stroke:#c87a35,color:#5c2f0c
  classDef ebpfNode fill:#d9f0d3,stroke:#4a9a3d,color:#163a13
  classDef commonNode fill:#c6e7bc,stroke:#4a9a3d,color:#163a13
  classDef kernNode fill:#efe1f7,stroke:#735a9c,color:#28194d

  class mainEntry,probe,mapr,cgrouply,output,tui goNode
  class pktcnt,flowproto,sockinfo,perf mapNode
  class tc,xdp,kprobe,cskb,ctrace ebpfNode
  class common commonNode
  class nic,l4fns,inet_sk,cg_mk kernNode
```

Reading the diagram:

- **Solid arrows** (`-->`) are control flow: `parseFlags` &#8594; mode select &#8594; attach the right BPF link object to the kernel surface.
- **Thick arrows** (`==>`) are the data plane: programs write counters into `pkt_count` (per-CPU LRU hash) and L7 labels into `flow_app_proto` (non-per-CPU LRU hash); userspace pulls both via `BatchLookup` (kernel &#8805; 5.6) and falls back to an iterator on older kernels.
- **Dotted arrows** (`-.->`) are auxiliary: load-time variable patches on the BPF spec, `#include`s of the shared header, and the cgroup-id &#8594; path lookup overlay in `output`/`tui`.

## Talks

The author has given several eBPF talks, available below along with the accompanying [slides](https://dkorunic.net/pdf/Korunic_eBPF.pdf):

- A shorter overview of eBPF features, capabilities, and implementation (35 minutes):

[![DORS/CLUC 2025: eBPF](https://img.youtube.com/vi/m8dbesXHOU4/0.jpg)](https://youtu.be/m8dbesXHOU4)

- A longer deep dive into eBPF features, capabilities, implementation, and security (~45 minutes, in Croatian):

[![DEEP 2024: eBPF: Features, capabilities and implementation](https://img.youtube.com/vi/9mQ03Cpfq_g/0.jpg)](https://youtu.be/9mQ03Cpfq_g)

- Talk about real-world caveats of using eBPF in production systems, [slides only](https://dkorunic.net/pdf/Korunic_eBPF2.pdf).

## Requirements

The eBPF programs need a kernel with BTF and at least Linux **5.2**: every mode keeps its load-time settings in read-only global variables (a `.rodata` map), which older kernels cannot create. Beyond that, each mode has its own floor, measured on real kernels (see [Tested kernels](#tested-kernels)): KProbes, drops and cgroup from **5.4** (the oldest upstream kernel tested above the 5.2 floor), XDP from **5.9** and TC from **6.6**. Enterprise kernels often backport these features: RHEL 8 (4.18) runs KProbes, drops and XDP, and RHEL 9 (5.14) and SUSE 15 SP6 (6.4) run every mode, including TC. On current distributions (Debian 13, Ubuntu 24.04 and later, RHEL 9/10) all modes work.

Loading eBPF programs typically requires root privileges. Additionally, pointer arithmetic in the eBPF code causes the [eBPF verifier](https://docs.kernel.org/bpf/verifier.html) to reject non-root use explicitly. The kernel must have BTF enabled, and certain features require more recent kernels, as shown in the table below.

BPF JIT (Just-In-Time compilation) should be enabled for best performance (most Linux distributions enable this by default):

```shell
sysctl -w net.core.bpf_jit_enable=1
```

In XDP mode, not all NIC drivers support **Native XDP** (where the XDP program is loaded by the NIC driver as part of the initial receive path; most common 10 Gbps drivers already support this) or **Offloaded XDP** (where the XDP program runs directly on the NIC hardware without using the CPU). If native or offloaded XDP is unavailable, the kernel falls back to **Generic XDP**, which offers reduced performance. Generic XDP requires no special NIC driver support, but operates much later in the networking stack, making its performance roughly equivalent to TC hooks.

The following table maps capture modes to their requirements and expected performance:

| Capture type                                        | Ingress | Egress | Performance    | Process tracking                           | Kernel required | SmartNIC required |
| --------------------------------------------------- | ------- | ------ | -------------- | ------------------------------------------ | --------------- | ----------------- |
| Generic [PCAP](https://github.com/dkorunic/pktstat) | Yes     | Yes    | Low            | No                                         | Any             | No                |
| [AF_PACKET](https://github.com/dkorunic/pktstat)    | Yes     | Yes    | Medium         | No                                         | v2.2            | No                |
| KProbes                                             | Yes     | Yes    | Medium+        | **Yes** (command, process ID, cgroup path) | v5.4            | No                |
| Cgroup (SKB)                                        | Yes     | Yes    | Medium+        | Partial (command, process ID)              | v5.4            | No                |
| TC (SchedACT)                                       | Yes     | Yes    | **High**       | No                                         | v6.6            | No                |
| XDP Generic                                         | Yes     | **No** | **High**       | No                                         | v5.9            | No                |
| XDP Native                                          | Yes     | **No** | **Very high**  | No                                         | v5.9            | No                |
| XDP Offloaded                                       | Yes     | **No** | **Wire speed** | No                                         | v5.9            | **Yes**           |

With SELinux enabled, kernels 5.6 through 5.13 (unless a distribution backported [the fix](https://github.com/torvalds/linux/commit/ff40e51043af63715ab413995ff46996ecf9583f)) write an audit record for every kernel-memory read an eBPF program makes. KProbes and drops modes make such reads for every packet, so on a busy host the audit backlog can grow until the OOM killer steps in ([pwru hit the same bug](https://github.com/cilium/pwru/blob/main/KNOWN_ISSUES.md)); `dmesg` then shows `audit: backlog limit exceeded`. Upgrade the kernel, or use TC, XDP or cgroup mode, which read packets directly.

### Tested kernels

The table below comes from [bpfcompat](https://github.com/Kernel-Guard/bpfcompat) v0.3.7 in command mode. Each row is a disposable QEMU/KVM guest booted from the distribution's own cloud image, with the real static `pktstat-bpf` binary (this commit, December 2026) shipped in. Each capture mode ran for two seconds, so a pass means that cilium/ebpf loaded every program and pktstat-bpf attached it, not just that libbpf accepted the object file. `KProbes+` is `--kprobes --resolve --nat --bpf-stats` with the `nf_nat` module loaded. XDP ran in generic mode, so the guest's only NIC kept its SSH session. Cgroup mode attached to the cgroup v2 root (`/sys/fs/cgroup`, or `/sys/fs/cgroup/unified` on hybrid hosts).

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

1. Nothing loads before 5.2: the programs' read-only globals need a `.rodata` map (`read- and write-only maps not supported (requires >= v5.2)`).
2. TC attaches through TCX, which is upstream from 6.6 only (`tcx not supported`). RHEL 9 and SUSE 15 SP6 backport it.
3. XDP attaches through a BPF link, which XDP has from 5.9 (`bpf_link not supported` on 5.4, `create link: invalid argument` on 5.8). RHEL 8 backports it.
4. These hosts mount only cgroup v1, and cgroup mode attaches to a v2 hierarchy (`create link: bad file descriptor`). Mounting cgroup2 should help, but this was not tested.
5. On 5.4, cgroup programs cannot call `bpf_get_current_task` or `bpf_get_socket_cookie`. cgroup mode detects this at start and runs without process attribution (command, PID) and network namespaces. Its cgroup is the socket's cgroup v2 one. Before 5.9 there is no `cgroup/sock_release` hook, so closed sockets leave the PID table by LRU eviction instead.

Other version-dependent features: `--bpf-stats` needs 5.8 (older kernels log a warning and run without it); drop reasons in `--drops` need 5.17 (older kernels count drops without a reason); `--nat` needs the `nf_nat` module and otherwise warns and runs without it. Oracle Linux 9 UEK7 (5.15) was in the matrix, but bpfcompat could not boot its profile.

Lists of XDP-compatible drivers:

- [xdp-project XDP driver list](https://github.com/xdp-project/xdp-project/blob/master/areas/drivers/README.org)
- [IO Visor XDP driver list](https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md#xdp)

## Byte and packet accounting

The `bytes` and `packets` columns are **not directly comparable across capture modes**. Each mode counts events at a different layer of the kernel stack, so the same flow yields different numbers depending on which hook is in use. All five BPF programs feed a single `update_val()` helper in `bpf/counter_common.h` that does `bytes += size; packets += 1`, but `size` and the granularity of one increment are defined per mode.

### What `bytes` measures

| Mode                      | Source of `size` per increment                                | Layer counted                        | Notes                                                                                                                                                                                           |
| ------------------------- | ------------------------------------------------------------- | ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TC (default)              | `skb->len` at TCX ingress/egress                              | L2+ (eth + VLAN + L3 + L4 + payload) | After GRO on ingress and before GSO segmentation on egress (when the NIC offloads TSO/GSO) — a single increment may cover a multi-MTU super-frame. No FCS.                                      |
| XDP                       | `bpf_xdp_get_buff_len(xdp)`                                   | L2+ (eth + VLAN + L3 + L4 + payload) | Runs before GRO, so each increment is one NIC frame. Ingress only.                                                                                                                              |
| cgroup_skb                | `skb->len` at `cgroup_skb/{ingress,egress}`                   | L3+ (IP + L4 + payload)              | The skb has already been advanced past the Ethernet header at this hook, so eth + VLAN bytes are excluded — roughly 14 B/packet lower than TC for the same flow.                                |
| KProbes (TCP)             | `tcp_sendmsg` / `tcp_sendpage` return, `copied_seq` advance   | **App payload only**                 | No TCP/IP/eth headers, no ACK overhead. Counts payload queued by `send()`/`write()`/`sendfile()` or consumed from the receive queue — not what is actually on the wire. Kernel TLS sends are not seen. |
| KProbes (UDP)             | `udphdr->len` − 8 on send, `len` arg on `skb_consume_udp`     | **App payload only**                 | Both directions count the datagram payload, as TCP does; empty datagrams are not counted.                                                                                                     |
| KProbes (ICMP send)       | RFC-synthesized error size                                    | Synthesized, not wire bytes          | v4: `8 B ICMP hdr + orig IP hdr + ≤ 8 B body` (RFC 792). v6: `8 B ICMPv6 hdr + min(orig_packet, 1232)` (RFC 4443). This is the size of the error message being constructed, not the wire frame. |
| KProbes (ICMP recv)       | IP payload length                                             | ICMP header + payload                | v4: IP `tot_len - ihl`; v6: IPv6 `payload_len`.                                                                                                                                                 |
| KProbes (ESP/AH/GRE/OSPF) | `process_l4_skb` → IP payload length                          | L4 + payload (no IP/eth headers)     | TCP/UDP/ICMP are deliberately skipped on the `ip{,6}_{local_out,rcv}` hooks to avoid double-counting with the protocol-specific kprobes.                                                        |
| KProbes (TCP retransmit)  | `skb->len` at the `tcp:tcp_retransmit_skb` tracepoint         | **Payload retransmitted**            | Filed under synthetic proto `253` and displayed as a separate row. Counted only once a retransmit went out (tail-loss probes included), so it matches the socket's `bytes_retrans`.            |

### Direction

Each row carries a `dir` field, `in` or `out`, so the two directions of a flow and upload versus download traffic can be told apart. Group by direction with `--aggregate-by dir`:

```shell
# Alert when a cgroup's upload or download alone exceeds 50 Mbps
pktstat-bpf --cgroup /sys/fs/cgroup/mygroup --timeout 5s --aggregate-by dir --exit-over 50Mbps
```

| Mode | `in` | `out` |
| ---- | ---- | ----- |
| TC | TCX ingress program | TCX egress program |
| XDP | always (ingress-only hook) | — |
| cgroup_skb | `cgroup_skb/ingress` | `cgroup_skb/egress` |
| KProbes | `tcp_cleanup_rbuf`, `skb_consume_udp`, `icmp{,v6}_rcv`, `ip{,v6}_rcv` | `tcp_sendmsg`, `tcp_sendpage` (<6.5), `tcp:tcp_retransmit_skb`, `ip{,6}_send_skb`, `__icmp_send`, `icmp6_send`, `ip{,6}_local_out` |

In KProbes mode, UDP rows store the remote end as `src` and the local end as `dst` in both directions, so for UDP `dir` is the only thing that tells send from receive. Before this field existed, the two directions were merged into one row.

### What `packets` measures

`packets` is incremented once per call to the BPF program (one `update_val` invocation), so its meaning also shifts with mode:

- **XDP** — one increment per NIC frame; closest to the wire packet count.
- **TC** — one increment per skb at the netdev hook. GRO-aggregated ingress frames and pre-GSO egress skbs are _each_ a single packet from TC's viewpoint, so this count can be lower than the wire packet count under heavy TCP load.
- **cgroup_skb** — one increment per skb at the cgroup hook (same GRO/GSO caveat as TC).
- **KProbes** — one increment per kernel function call. For TCP this counts `tcp_sendmsg` / `tcp_cleanup_rbuf` invocations (i.e. app-level read/write calls), **not** TCP segments. For UDP it counts datagrams; for ICMP send it counts errors constructed; for ESP/AH/GRE/OSPF it counts skbs at `ip{,6}_{local_out,rcv}`. None of these match the wire packet count for TCP.

### Practical comparison

For the same TCP transfer of, say, an HTTP body of N bytes, the modes will report roughly:

- **XDP** ≈ wire bytes received (eth + IP + TCP + payload, plus ACKs received). One packet per NIC frame.
- **TC** ≈ both directions, with GRO/GSO inflation; totals are close to what `/proc/net/dev` reports for the interface.
- **cgroup_skb** ≈ TC numbers minus ~14 B/packet (no eth header), but with PID attribution.
- **KProbes** ≈ N bytes of app payload across `tcp_sendmsg` / `tcp_cleanup_rbuf` rows — no headers, no ACK overhead. Retransmits appear under proto `253`, counted as the payload actually resent.

**Rule of thumb:** XDP and TC are wire-ish, cgroup_skb is L3-ish, KProbes are app-ish (with the per-protocol exceptions in the table above). If you need numbers that compare cleanly to wire captures (`tcpdump`, NIC counters), prefer XDP or TC; if you need per-process attribution, accept that KProbe and cgroup_skb numbers are measured at higher layers and will under-report wire bytes accordingly.

## Usage

```shell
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
      --max-entries UINT       override pkt_count, flow_app_proto, flow_rtt, flow_dns, nat_xlat and sock_info map max_entries (0 = compile-time default) (default: 0)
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

Use `--iface` to specify the network interface to capture on. In TC and XDP modes it takes a comma-separated list (`--iface eth0,eth1`); every interface feeds the same counters, so the report covers all of them.

`--timeout` stops the program after the specified duration (`0` runs until interrupted). You can also interrupt it at any time with Ctrl-C, SIGTERM, or SIGINT.

Every flag can also be set from an environment variable named `PKTSTAT_` plus the long flag name in upper case, with hyphens turned into underscores: `PKTSTAT_MAX_ENTRIES=262144`, `PKTSTAT_IFACE=eth1`. This suits systemd units and container specs. A flag given on the command line takes precedence over the variable.

`--top N` limits the output to the N busiest rows, for per-flow and `--aggregate-by` output and in the TUI.

`--host`, `--port` and `--proto` filter the flows shown. Each takes a comma-separated list and matches if any entry does, and when you combine them a flow must pass all of them:

```shell
# PostgreSQL traffic to or from the 10.0.0.0/8 network only
pktstat-bpf --host 10.0.0.0/8 --port 5432 --proto tcp
```

`--netns` keeps only traffic in the given network namespaces: names from `ip netns` (`/run/netns`), inode numbers (`ls -iL /proc/PID/ns/net`), or paths such as `/proc/1234/ns/net`, up to 8 of them. It needs `--kprobes`, `--cgroup` or `--drops`; TC and XDP capture one interface, which lives in a single namespace anyway. `--mark MARK[/MASK]` keeps only packets whose firewall mark matches (`--mark 0x10`, `--mark 0xa00/0xf00`), in TC, cgroup and drops modes. As in iptables, the packet's mark is masked and compared with MARK, so MARK may not set bits outside MASK (that is rejected, since it could never match).

`--host` accepts addresses and CIDR prefixes, matched against either end of the flow. `--port` takes ports and inclusive ranges (`53,8000-8100`) and only matches TCP, UDP and SCTP, because ICMP, IGMP, IPsec, GRE, OSPF and ARP use the port fields for other metadata. `--proto` takes the protocol names shown in the output, case-insensitive (`tcp`, `udp`, `icmpv4`, `ipv6-icmp`, `gre`, `arp`, `l2`, …), and an unknown name is rejected. `--host` accepts up to 16 entries.

The filters are compiled into the eBPF programs at load time, so filtered-out traffic is dropped in the kernel before it is counted. That has three effects:
- It never takes up `pkt_count` or `flow_app_proto` entries, which matters on a busy host where you only care about a few flows.
- It costs little: protocols and ports are looked up in bitmaps, and only the host list is scanned.
- `--aggregate` with a filter keeps the eviction-proof totals-only fast path, because the grand total is filtered too.

When the per-flow map is too small for the number of flows, its LRU eviction discards flows together with their counters. pktstat-bpf compares the flow rows against its eviction-proof grand total, and when more than 1% of the bytes belong to no row it prints a warning on stderr (shown in the TUI status line too) suggesting a larger `--max-entries`.

pktstat-bpf also warns about **half-open TCP flows**: rows whose flags show a SYN but never an ACK, so the handshake never completed (unanswered, or refused with an RST). One source with 20 or more of them is reported as a scan, and one target `ip:port` with 20 or more as a SYN flood. Spoofed floods come from many sources, so they show up under the target. The warning goes to stderr (and the TUI status line), for example:

```
Warning: half-open TCP flows: scan from 10.99.0.2 (40 flows, 40 targets on 1 host)
```

It needs TCP flags, so it works in TC, XDP, cgroup and drops modes, not KProbes. With `--interval` each report checks only that interval's flows, so an old scan is not reported again.

`--tui` switches to a simple interactive TUI designed for continuous monitoring. The following keyboard shortcuts are available:

| Key       | Action                    |
| --------- | ------------------------- |
| `↑` / `k` | Move up                   |
| `↓` / `j` | Move down                 |
| `q` / `x` | Exit                      |
| `r`       | Redraw and jump to top    |
| `0`       | Sort by bitrate (default) |
| `1`       | Sort by packet count      |
| `2`       | Sort by byte count        |
| `3`       | Sort by source IP         |
| `4`       | Sort by destination IP    |
| `5`       | Sort by protocol          |
| `6`       | Sort by L7 protocol       |
| `p`       | Pause / resume refreshing |
| `a`       | Cycle through grouped views (each `--aggregate-by` key), then back to per-flow |
| `/`       | Filter rows by a substring of any column; `Enter` applies, `Esc` clears |

`--aggregate-by KEY` with `--tui` opens on that grouped view. `--top` and the `--host`/`--port`/`--proto` filters apply in the TUI as well.

`--json` outputs traffic statistics in JSON format.

`--xdp` switches from TC eBPF mode to XDP eBPF mode for higher performance, at the cost of disabling egress statistics. Note that the program may reset the interface on exit, so it is recommended to run it inside [screen](https://www.gnu.org/software/screen/) or [tmux](https://github.com/tmux/tmux).

`--xdp_mode` overrides the XDP attach mode from the default `auto` (best-effort between native and generic) to `native` or `offload`, for NIC drivers or hardware that support those modes.

`--kprobes` switches to KProbe mode to track TCP and UDP traffic per process. Performance is lower compared to TC and XDP modes, but all per-process traffic is visible across all cgroups, containers, and Kubernetes pods. Additional details such as process command name, process ID, and control group are displayed.

### Per-flow annotations

Rows can carry more than byte and packet counts. Each annotation is omitted when absent.

- **TCP flags** (`flags: SYN|ACK`, JSON `tcpFlags`): the union of the flags seen on the flow, in TC, XDP, cgroup and drops modes. A flow stuck at `SYN` never completed its handshake, and an `RST` was a reset. In `--drops`, `flags: SYN` with `reason: NO_SOCKET` is a connection attempt to a closed port. KProbes rows have none, because those hooks see socket calls, not segments. `--aggregate-by tcpflags` groups by them.
- **TCP round-trip time** (`srtt: 1.2ms`, JSON `srttUs`): the connection's smoothed RTT as the kernel last estimated it (`tcp_sock.srtt_us`). It is a gauge, the latest value rather than an average over the run, and appears once the kernel has a first sample. KProbes reads it whenever the process sends or reads. cgroup mode reads it from the packet's socket in both directions. TC reads it on egress: an ingress packet has no socket yet at that hook, so the ingress row takes the value from its egress counterpart. XDP has no socket and no RTT. Only TCP that terminates on this host has a socket, so forwarded traffic has none. Values above 60 s are discarded as junk rather than shown.
- **Connect time** (`connect: 1.002s`, JSON `connectUs`, KProbes mode): how long the local `connect()` took, from the SYN to `ESTABLISHED`, timed from the `sock:inet_sock_set_state` tracepoint. Unlike `srtt` it includes SYN retransmits: a connection whose first SYN was lost shows about 1 s here while its `srtt` stays at the path's real RTT. It covers only connections this host opened. An accepted socket is created when the final ACK arrives, so the server side has no handshake to time.
- **IP header marks** (`ttl: 52-58, dscp: 46, ecn: CE`; JSON `ttlMin`, `ttlMax`, `dscp`, `ecn`; TC, XDP and cgroup modes): the range of IP TTL / IPv6 hop limit values the flow arrived with, the DSCP values it was marked with (ORed together, a single value in practice) and its ECN marks: `ECT` when it used an ECN-capable codepoint, `CE` when a router signalled congestion on it. A TTL that varies within one flow points at a path change or spoofed packets. 64, 128 and 255 minus the TTL estimate the hop count for Linux, Windows and network-gear senders. Egress rows show this host's own values.
- **TLS** (`tls: TLS 1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 http/1.1`, JSON `tlsVersion`, `tlsCipher`, `alpn`, with `--tls`): the protocol version and cipher suite the server picked, read from its ServerHello, which shows flows still on TLS 1.0/1.1 or weak ciphers. The ALPN protocol (`h2`, `http/1.1`) is there only up to TLS 1.2: TLS 1.3 sends it encrypted. One ServerHello is copied per flow, in TC, XDP (inbound flows), cgroup and KProbes modes. KProbes reads a received hello from the packet's linear data only, so it can miss one that the NIC delivered in page fragments.
- **Older kernels**: the signatures for MySQL, Redis, Kafka, MongoDB, SMB and Kerberos and the tunnel decoding below make the TC, XDP and cgroup programs much harder for the kernel's verifier. On kernels before 5.10 with `--resolve` or `--tls`, and on any kernel that rejects the program as too large, pktstat-bpf loads them without those parts and says so in a warning.
- **Tunnels** (`inner: 10.244.1.1:47428 -> 10.244.1.2:8080 TCP, vni: 4097`, JSON `innerSrcIp`, `innerDstIp`, `innerSrcPort`, `innerDstPort`, `innerProto`, `vni`; TC, XDP and cgroup modes): for VXLAN (UDP 4789) and Geneve (UDP 6081) rows, the flow inside the tunnel and its network identifier, from the first packet of the outer flow. Both encapsulations derive the outer source port from a hash of the inner flow, so one outer row normally carries one inner flow. When two inner flows hash to the same port, the row keeps the first one's label. IPv6 inner packets are labelled with their first next-header, so one carrying an extension header shows that header instead of TCP or UDP.
- **Network names** (`srcNet: office, dstNet: zoom`, JSON `srcNetName`/`dstNetName`, with `--netnames FILE`): the named address range each end belongs to, from a file of `name cidr [cidr...]` lines (`#` starts a comment, the longest matching prefix wins). Group by it with `--aggregate-by srcnetname`, `dstnetname` or `netnamepair` to see how much traffic goes to a cloud provider, a SaaS service or another site.
- **Community ID** (`communityId: 1:LQU9qZlK+B5F3KDmev6m5PMibrg=`, JSON `communityId`, with `--community-id`): the [Community ID](https://github.com/corelight/community-id-spec) v1 hash of the flow, the same value Zeek, Suricata and Elastic attach to a connection, so pktstat-bpf rows can be joined with their logs. Both directions of a flow get the same ID.
- **DNS** (`dns: NXDOMAIN, dnsErrors: 1/3, dnsLatency: 4ms`; JSON `dnsRcode`, `dnsResponses`, `dnsErrors`, `dnsLatencyUs`): for UDP flows to or from port 53, the number of responses, how many had a non-zero response code, the latest response code, and the mean time from query to response. Both rows of an exchange carry it. Latency needs both packets: XDP sees only ingress, so on a client it reports response codes without latency. KProbes reads only linear packet data, which usually holds a DNS message. DNS over TCP and DoH/DoT are not tracked. `--aggregate-by dnsrcode` groups by the latest response code.
- **NAT** (`nat: 10.244.0.7:8080 -> 192.0.2.10:50000`, JSON `natSrcIp`/`natDstIp`/`natSrcPort`/`natDstPort`, with `--nat`): the flow's other side of a netfilter NAT. A pre-NAT row shows where it was translated to, and a post-NAT row shows where it came from. Typical cases are a Kubernetes or Docker service address and the pod behind it, or a masqueraded client and its public address. It works in every mode, through a kprobe on `nf_nat_manip_pkt`, so the `nf_nat` module must be loaded. If it is not, pktstat-bpf warns and runs without NAT. TCP and UDP only. IPVS (kube-proxy's `ipvs` mode) is a different code path and is not covered.
- **Host names** (`srcHost: api.github.com`, JSON `srcHost`/`dstHost`, with `--resolve`): the name a DNS answer seen in the captured traffic gave the address, i.e. the name the application asked for (CNAME chains map back to it), or the server name (SNI) a TLS client sent in its ClientHello. No lookups are made: a reverse (PTR) query is slow, tells the resolver what is being watched, and names a CDN edge rather than the site. A name therefore appears only once its DNS answer or TLS handshake has passed by after pktstat-bpf started; long-lived connections opened earlier stay unnamed. It works in TC, XDP, cgroup and KProbes modes. DNS comes from UDP only (not DoT/DoH), from the first 512 bytes of each response. SNI comes from the first ClientHello of each TCP flow. A hello split across segments (a large post-quantum key share, seen per frame under XDP or without GRO) is followed into the segments after it, as long as they arrive in order and each is at most 2048 bytes; a hello lost or reordered there stays unnamed, and Encrypted Client Hello hides the real name. The TUI shows the name in place of the address. `--aggregate-by srchost` / `dsthost` group by it, falling back to the address.
- **Cgroup on TC egress** (`cgroup: /system.slice/nginx.service`, JSON `cgroup`, TC mode): the cgroup of the local socket that sent the packet, read with `bpf_skb_cgroup_id`. That is the socket's cgroup, not the current task's, so retransmits and ACKs sent from softirq are still credited correctly, and container traffic forwarded through the host keeps the container's cgroup. Ingress rows have none: at the TC hook no local socket owns the packet yet, and after a veth crossing the socket can still be the sender's in another container. Packets the kernel generates itself (RSTs, IPv6 MLD) come from root-cgroup sockets and are left blank. It needs cgroup v2 (a hybrid host's unified hierarchy counts). `--aggregate-by cgroup` totals egress per cgroup.
- **Interface** (`iface: eth1`, JSON `iface`, TC and XDP): the interface the row was counted on. Plain output shows it only when `--iface` names more than one. `--aggregate-by iface` totals traffic per interface.
- **First and last seen** (JSON `firstSeen`, `lastSeen`, `idleSec`, `flowBitrate`): when the flow was first and last counted, to the second, how long it has been idle, and its bitrate over its own active span (at least one second). `bitrate` is unchanged: it spreads the bytes over the whole run, so sorting and aggregates compare flows on one scale, while `flowBitrate` shows how fast a short burst actually was. Every mode. A flow evicted from the LRU map and seen again starts over.
- **Role** (JSON `role`: `client` or `server`, of the row's source end): in KProbes mode it is exact for TCP, taken from the handshake (`SYN_SENT` → `ESTABLISHED` is the side that connected, `SYN_RECV` → `ESTABLISHED` the side that accepted). Otherwise, and for UDP, it is inferred: the end on an ephemeral port (this host's `ip_local_port_range`, or 49152 and above) is the client. Where that range covers nearly every port (1024–65535 is common), the endpoint that recurs across flows is the server. A one-off pair of high ports stays unknown. `--aggregate-by service` groups by the server end (`10.0.0.1:443/TCP`), which totals each service's traffic across all its clients.
- **Failed connections** (`connFail: refused`, JSON `connFail`, KProbes mode): why a TCP connection failed or was torn down: `refused` (RST to the SYN), `timeout`, `host-unreachable`, `net-unreachable`, `reset` (RST on an established connection), or `aborted` (the application gave up while still connecting). It comes from the `sock:inet_sock_set_state` tracepoint (kernel 4.16+). A connection that never carried data has no counted row, so it gets one of its own with zero packets; with `--interval` it is reported once, in the interval it failed in. `--aggregate-by connfail` groups by the reason.

`--cgroup <path>` measures ingress and egress traffic for the specified control group. Process command name and process ID are displayed when available.

In KProbes and cgroup modes each row also records the network namespace it belongs to, shown as `netns:` (a `/run/netns` name, `init` for PID 1's namespace, else the inode) whenever it is not pktstat-bpf's own. This matters for containers: traffic between the host and a container, or between two containers, passes through two network stacks on the same machine, so KProbes counts it twice — once as sent in one namespace and once as received in the other. Those rows now differ by `netns`, and `--netns` or `--aggregate-by netns` separates them. In cgroup mode the namespace comes from socket creation, like the process ID, so sockets created before pktstat-bpf started, and server-side sockets from `accept()`, have none.

`--drops` counts packets the kernel *dropped* instead of the traffic it carried, per flow and drop reason (`NETFILTER_DROP`, `NO_SOCKET`, `TCP_CSUM`, `QDISC_DROP`, …). It attaches to the `skb:kfree_skb` tracepoint, so it sees drops anywhere in the stack, in every namespace, independent of the other capture modes. The reason names are read from the running kernel, so new ones appear without an update; kernels before 5.17 record no reason and show `unknown`. Rows carry the namespace but no process, since a packet is usually dropped in softirq context. Every output option works with it, including thresholds:

```shell
# Which flows is the firewall dropping, and why?
pktstat-bpf --drops --aggregate-by reason
# Exit 2 if anything in the "web" namespace drops more than 100 packets/s
pktstat-bpf --drops --netns web --exit-over-pps 100 --timeout 10s
```

`--max-entries <n>` overrides the compile-time default `MaxEntries` for all sized BPF maps: `pkt_count` (per-flow counters), `flow_app_proto` (L7 labels), `sock_info` (PID attribution in cgroup mode), and the per-flow annotation maps (`flow_rtt`, `flow_dns`, `nat_xlat`, `conn_fail`, `flow_role`, `flow_connect`, `flow_tunnel`). A value of `0` keeps the default. Increase it on very busy systems where flow cardinality exceeds the default and you observe truncated output.

`--no-arp` disables ARP capture in TC and XDP modes. ARP is enabled by default; pass this flag to skip the `parse_arp` dispatch entirely (e.g. on hosts where ARP traffic is noise). The flag is a no-op in KProbes and cgroup modes, which do not see ARP.

### SCTP and IGMP

SCTP rows carry the ports from the SCTP common header, like UDP, so `--port` and the `port`/`service` aggregate keys work for them (Diameter, SIGTRAN, S1AP). IGMP rows show the message type and version instead of ports: `type: query, v2`, `type: report, v3`, `type: leave, v2` (JSON `igmpType`, `igmpVersion`). Query versions are inferred from the message length, as in RFC 3376. Both work in TC, XDP, cgroup and drops modes. KProbes also counts IGMP, but not SCTP, whose send path the kernel inlines past every hook.

### Non-IP (L2) frames

In TC and XDP modes, Ethernet frames that are neither IP nor (parsed) ARP become `L2` rows instead of being skipped, so they show up in the flow list and in the totals:

```
bitrate: 1.0 kbps, packets: 17, bytes: 1020, proto: L2, dir: in, src: 02:00:00:00:00:02, dst: 01:80:c2:00:00:0e, type: LLDP
bitrate: 1.0 kbps, packets: 17, bytes: 1020, proto: L2, dir: in, src: 02:00:00:00:00:02, dst: 01:80:c2:00:00:00, type: LLC/STP
```

`type` is the EtherType by name (LLDP, PROFINET, MPLS, PPPoE-D/-S, Slow (LACP), MACsec, PTP, EtherCAT, GOOSE, SV, EAPOL, …) or as hex; 802.3 frames show as `LLC`, followed by the DSAP (`STP`, `SNAP`, `OSI`, …). JSON rows carry `srcMac`, `dstMac` and `l2Type` and leave `srcIp`/`dstIp` empty. `--drops` reports frames dropped before an IP header could be read the same way, without MACs (e.g. `type: LLDP, reason: UNHANDLED_PROTO` on a host running no LLDP agent). `--proto l2` selects these rows; `--host` never matches them, since they have no IP address.

### Aggregate output

`--aggregate` (`-a`) replaces the per-flow rows with a single total, which is what a monitoring script wants when it only needs to compare bandwidth against a threshold:

```shell
# Did this cgroup exceed a threshold over the last 5 seconds?
pktstat-bpf --cgroup /sys/fs/cgroup/mygroup --timeout 5s --aggregate --json
```

```json
[{ "bytes": 12345678, "packets": 4711, "bitrate": 19753084.8, "pps": 942.2 }]
```

Output is always a JSON **array**, so `jq '.[0].bytes'` works whether or not you group. In plain mode the same run prints one line:

```
bitrate: 19.75 Mbps, pps: 942.20, packets: 4711, bytes: 12345678
```

`--aggregate` is more than a convenience wrapper around `awk`. It flips a load-time constant that makes the verifier fold away every per-flow write, so the eBPF programs stop updating the `pkt_count` hash and stop running the L7 sniffer altogether, and counting collapses to a single per-CPU array increment. That has two consequences:

- **It is faster.** Per-packet work drops to a header parse plus one array index, and reading the result costs one lookup instead of a full walk of up to `--max-entries` map entries.
- **It is more accurate.** `pkt_count` is an LRU map: under heavy flow churn it evicts entries and their byte counters are lost. Summing that map in userspace therefore *undercounts* exactly when traffic is heaviest — the case a threshold check exists to catch. The aggregate counter is a fixed-size array that can never evict, so its byte count is exact.

Because no per-flow rows are materialised, a `--aggregate` total reports no `flows` field at all — the count is unknown rather than zero.

`--aggregate-by <key>` groups the totals instead of collapsing them completely. It implies `--aggregate`. The keys are:

| Key | Groups by |
| --- | --- |
| `cgroup`, `comm`, `pid` | process attribution (KProbes and cgroup modes) |
| `proto`, `l7`, `dir` | L4 protocol, detected L7 protocol, direction (`in` / `out`) |
| `pod`, `container` | Kubernetes pod UID and short (12-character) container ID, parsed from the cgroup path (KProbes and cgroup modes; systemd and cgroupfs drivers, containerd, CRI-O and Docker) |
| `srcip`, `dstip`, `pair` | source address, destination address, or the `src -> dst` pair |
| `srcnet`, `dstnet` | enclosing `/24` (IPv4) or `/64` (IPv6), which helps spot a DoS source spread over one network |
| `srcport`, `dstport` | port with protocol, e.g. `443/TCP`; only TCP and UDP rows have one |
| `tcpflags` | union of TCP flags seen, e.g. `SYN` for handshakes that never completed |
| `dnsrcode` | latest DNS response code (`NOERROR`, `NXDOMAIN`, …) of port-53 flows |
| `srcnetname`, `dstnetname`, `netnamepair` | the `--netnames` range each end falls in, or both ends in a fixed order (`office <-> zoom`), so the two directions of a conversation total together |

For example:

```shell
pktstat-bpf --kprobes --timeout 5s --aggregate-by comm
```

```
key: curl, bitrate: 6.00 Kbps, pps: 7.00, packets: 7, bytes: 750, flows: 2
key: dig, bitrate: 2.00 Kbps, pps: 3.00, packets: 3, bytes: 250, flows: 1
```

Grouping needs the per-flow rows to attribute traffic, so `--aggregate-by` keeps the normal capture path and sums in userspace. It therefore carries the same LRU caveat as regular output, and it *does* report `flows`. Rows whose grouping field is empty — for example `--aggregate-by cgroup` in TC or XDP mode, which have no cgroup attribution — are collected under the key `unknown`.

A plain `--aggregate` is ignored with `--tui`, while `--aggregate-by` chooses the TUI's starting view.

### Interval output

By default, pktstat-bpf prints one report when the capture window closes. `--interval DURATION` instead prints a report every interval that covers only the traffic since the previous one, so one long-running process can feed a log shipper or a monitoring pipeline without reloading the eBPF programs for each sample (for XDP, reloading can reset the NIC):

```shell
# One JSON array per line every 10 seconds, until interrupted
pktstat-bpf --interval 10s --timeout 0 --json --aggregate-by srcnet --top 20
```

In JSON mode each interval is one array on one line (JSON Lines), and every row in it carries the report time as `"time"` (RFC 3339, end of the interval). In plain mode each report starts with a `--- <RFC 3339 timestamp> ---` header with the same time. Flows with no traffic in an interval are left out. When the run ends, a final partial interval is printed only if it covers at least half an interval: rates over a few milliseconds are noise, and could trip a threshold on their own. Remember the default `--timeout` of 10 minutes: pass `--timeout 0` to run indefinitely.

The kernel counters are cumulative and are never reset, because resetting them would race with the eBPF programs. pktstat-bpf instead subtracts the previous snapshot in userspace. When LRU eviction drops a flow and it reappears with a smaller counter, all of its new count is treated as traffic in the current interval.

### Exit-code thresholds

`--exit-over <bitrate>` and `--exit-over-pps <rate>` turn the threshold comparison itself into the exit status, so a monitoring script needs no parsing at all:

```shell
pktstat-bpf --cgroup /sys/fs/cgroup/mygroup --timeout 5s --exit-over 100Mbps || alert
```

| Exit status | Meaning |
| ----------- | ------- |
| `0` | Under the threshold |
| `2` | Threshold exceeded |
| `1` | The measurement failed (bad flags, attach error, unreadable counters) |

`2` rather than `1` for the exceeded case is deliberate: a permissions or attach failure must not be indistinguishable from a genuine traffic spike, or a broken run would page someone about bandwidth. The split follows the Nagios-plugin convention, where `2` is CRITICAL and a non-result is its own status.

The bitrate threshold accepts the same units `pktstat-bpf` prints, such as `100Mbps`, `1.5 Gbps`, `2G`, or a bare `1000000` for bits per second, so you can paste in a figure from earlier output. Both flags imply `--aggregate`, and the statistics are still printed normally, so one run both logs the measured value and sets the status you branch on.

`--exit-over-pps` checks packets per second instead and accepts `50000`, `50k`, `1.5M` or `50kpps`. That catches floods of small packets, such as a SYN flood, which move many packets but few bytes and so never trip a bitrate limit. A bitrate unit such as `100Mbps` is rejected rather than read as a packet rate. When both flags are given, the run exits with `2` if either threshold is exceeded.

```shell
pktstat-bpf --timeout 5s --exit-over-pps 100k || alert "packet flood"
```

With `--interval`, thresholds are checked after every interval, and the first interval that exceeds one ends the run with status `2`. That gives you a watch-until-spike loop. `--top` only trims what is printed: a group that is over the threshold still trips it even when it is not displayed.

It also composes with `--aggregate-by`, where it fires if **any** single group is over the line rather than only when the combined total is:

```shell
# Alert when any one process exceeds 50 Mbps, not just when the host does.
pktstat-bpf --kprobes --timeout 5s --aggregate-by comm --exit-over 50Mbps
```

> [!NOTE]
> Which capture mode you pick changes what the total *means*. `--cgroup` counts `skb->len`, closest to real bandwidth. `--kprobes` counts payload bytes handed down from userspace at hooks like `tcp_sendmsg`, which is not the same as wire bytes. For bandwidth threshold checks against a cgroup, prefer `--cgroup`. See [Byte and packet accounting](#byte-and-packet-accounting).

### Overhead of pktstat-bpf itself

`--bpf-stats` asks the kernel to time every run of pktstat-bpf's eBPF programs (`BPF_ENABLE_STATS`, kernel 5.8+) and reports, at exit on stderr, the runs, total and per-run time of each program:

```
eBPF tc_ingress: 289 runs, 345.443µs total, 1.195µs/run
eBPF tc_egress: 77 runs, 110.046µs total, 1.429µs/run
```

The same figures are exported under `--metrics`. While the flag is on, the kernel times every BPF program on the host, not just these, which costs a little itself; it turns off when pktstat-bpf exits.

### Prometheus metrics

`--metrics ADDR` serves the counters at `http://ADDR/metrics` in the Prometheus text format, in every capture mode and alongside the CLI or TUI. The listener is bound at startup, so a busy port fails before anything is attached. For a long-running exporter, disable the timeout:

```shell
pktstat-bpf --kprobes --timeout 0 --metrics :9090 --aggregate-by comm > /dev/null
```

| Metric | Type | Source |
|--------|------|--------|
| `pktstat_bytes_total`, `pktstat_packets_total` | counter | `total_count`: exact, immune to flow-table eviction |
| `pktstat_group_bytes_total{KEY="…"}`, `pktstat_group_packets_total{KEY="…"}` | counter | per `--aggregate-by KEY` group |
| `pktstat_group_flows{KEY="…"}` | gauge | flows in the group |
| `pktstat_bpf_prog_runs_total{prog="…"}`, `pktstat_bpf_prog_run_seconds_total{prog="…"}` | counter | with `--bpf-stats`: runs and run time of each of pktstat-bpf's eBPF programs |
| `pktstat_resolve_events_lost_total` | counter | with `--resolve`: DNS answers and TLS ClientHellos lost to a full perf buffer, so their names are missing |

The label name is the `--aggregate-by` key itself (`comm`, `cgroup`, `dstnet`, …). Per-group series exist only with `--aggregate-by`, because per-flow labels would create one series per 5-tuple. The `--host`/`--port`/`--proto` filters apply. Group counters add each scrape's growth of the flows, so a flow evicted from the LRU flow table keeps its bytes counted and the counters never go down. A group with no flows left is dropped from the output; if it comes back, its series starts again from that point.
