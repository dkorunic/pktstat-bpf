// @license
// Copyright (C) 2025  Dinko Korunic
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"log"
	"net"
	"os"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
)

// startKProbes attaches a series of eBPF programs to kernel functions using KProbes.
//
// This function iterates over a slice of kprobeHook structs, each containing a kernel function
// name (kprobe) and an associated eBPF program. It attempts to attach each eBPF program to its
// respective kernel function using KProbes. If a Kprobe cannot be attached, an error message
// is logged, but the function continues with the next Kprobe.
//
// The function first checks if KProbes are supported by the current kernel. If not supported,
// it logs a fatal error and terminates the program.
//
// Parameters:
//
//	hooks []kprobeHook: A slice of kprobeHook structs, where each struct contains a kernel
//	function name and an associated eBPF program.
//
//	links []link.Link: A slice of link.Link objects to which successfully attached KProbes
//	are appended.
//
// Returns:
//
//	[]link.Link: The updated slice of link.Link objects, including any newly attached KProbes.
func startKProbes(hooks []kprobeHook, links []link.Link) []link.Link {
	var l link.Link

	err := features.HaveProgramType(ebpf.Kprobe)
	if errors.Is(err, ebpf.ErrNotSupported) {
		log.Fatalf("KProbes are not supported on this kernel")
	}

	if err != nil {
		log.Fatalf("Error checking KProbes support: %v", err)
	}

	links = slices.Grow(links, len(hooks))

	initialLen := len(links)
	missing := make(map[string]bool)

	for _, kp := range hooks {
		if missing[kp.kprobe] {
			continue
		}

		if kp.ret {
			l, err = attachKretprobe(kp)
		} else {
			l, err = link.Kprobe(kp.kprobe, kp.prog, nil)
		}

		if err != nil {
			if kp.optional && errors.Is(err, os.ErrNotExist) {
				missing[kp.kprobe] = true

				continue
			}

			log.Printf("Unable to attach %q KProbe (return: %v): %v", kp.kprobe, kp.ret, err)

			continue
		}

		links = append(links, l)
	}

	if len(links) == initialLen {
		log.Fatal("Error attaching KProbes: no KProbes were successfully attached")
	}

	log.Printf("Using KProbes mode w/ PID/comm tracking")

	return links
}

// kretprobeMaxActive is the kernel's KRETPROBE_MAXACTIVE_MAX. The default,
// about 2×CPUs, counts threads *inside* the function at once: a thread
// blocked in tcp_sendmsg on a full send buffer holds its slot, and returns
// beyond the limit are silently dropped — 64 blocked senders on 8 CPUs lost
// 96 of 512 counted sends. Ceiling: more than 4096 threads blocked in one
// call at once still miss; fexit has no such limit if that ever matters.
const kretprobeMaxActive = 4096

// attachKretprobe attaches with the raised maxactive, which the kernel only
// accepts through the legacy tracefs interface. Without tracefs it falls
// back to the default limit rather than losing the probe.
func attachKretprobe(kp kprobeHook) (link.Link, error) { //nolint:ireturn // link.Kretprobe itself returns the interface
	l, err := link.Kretprobe(kp.kprobe, kp.prog, &link.KprobeOptions{RetprobeMaxActive: kretprobeMaxActive})
	if err == nil {
		return l, nil
	}

	log.Printf("Unable to raise %q kretprobe maxactive (%v); concurrent blocked calls may go uncounted", kp.kprobe, err)

	return link.Kretprobe(kp.kprobe, kp.prog, nil)
}

// startXDP attaches an eBPF XDP program to a network interface for packet counting.
//
// This function checks if the XDP program type is supported by the kernel. If supported,
// it attaches the XDP program to the specified network interface's ingress path. Note that
// egress support is not available for XDP, and the function requires at least a v5.9 kernel
// for BPF_LINK_CREATE, though it might work with older RHEL kernels.
//
// Parameters:
//
//	objs xdpObjects: Contains the eBPF programs, including the XDP program to be attached.
//	ifaces []*net.Interface: The network interfaces to which the XDP program should be attached.
//	links []link.Link: A slice of existing link.Link objects to which the newly attached XDP link
//	                    will be appended.
//
// Returns:
//
//	[]link.Link: The updated slice of link.Link objects, now including the newly attached XDP link.
func startXDP(objs xdpObjects, ifaces []*net.Interface, links []link.Link) []link.Link {
	var l link.Link

	err := features.HaveProgramType(ebpf.XDP)
	if errors.Is(err, ebpf.ErrNotSupported) {
		log.Fatalf("XDP not supported on this kernel")
	}

	if err != nil {
		log.Fatalf("Error checking XDP support: %v", err)
	}

	// XDP is ingress-only; BPF_LINK_CREATE needs v5.9+ (RHEL backports may work).
	for _, iface := range ifaces {
		l, err = link.AttachXDP(link.XDPOptions{
			Program:   objs.XdpCountPackets,
			Interface: iface.Index,
			Flags:     xdpAttachFlags,
		})
		if err != nil {
			log.Fatalf("Error attaching %q XDP ingress: %v", iface.Name, err)
		}

		links = append(links, l)
	}

	log.Printf("Starting on interface %q using XDP (eXpress Data Path) eBPF mode", *ifname)
	log.Printf("Due to XDP mode, egress statistics are not available. Upon program exit, interface reset may happen on some cards.")

	return links
}

// startTC attaches an eBPF program to a network interface for packet counting using
// the Traffic Control (TC) eBPF mode. The function checks if the TC eBPF mode is
// supported by the kernel. If supported, it attaches the program to both the ingress
// and egress paths of the specified network interface. Note that TC eBPF mode requires
// at least a v6.6 kernel.
//
// Parameters:
//
//	objs tcObjects: Contains the eBPF programs, including the TC program to be
//	                attached.
//	ifaces []*net.Interface: The network interfaces to which the TC program should
//	                         be attached.
//	links []link.Link: A slice of existing link.Link objects to which the newly
//	                    attached TC links will be appended.
//
// Returns:
//
//	[]link.Link: The updated slice of link.Link objects, now including the newly
//	             attached TC links.
func startTC(objs tcObjects, ifaces []*net.Interface, links []link.Link) []link.Link {
	var l link.Link

	err := features.HaveProgramType(ebpf.SchedACT)
	if errors.Is(err, ebpf.ErrNotSupported) {
		log.Fatalf("SchedACT not supported on this kernel")
	}

	if err != nil {
		log.Fatalf("Error checking SchedACT support: %v", err)
	}

	// TCX ingress + egress; requires v6.6+.
	for _, iface := range ifaces {
		for _, dir := range [...]struct {
			prog   *ebpf.Program
			name   string
			attach ebpf.AttachType
		}{{objs.TcIngress, "ingress", ebpf.AttachTCXIngress}, {objs.TcEgress, "egress", ebpf.AttachTCXEgress}} {
			l, err = link.AttachTCX(link.TCXOptions{
				Program:   dir.prog,
				Attach:    dir.attach,
				Interface: iface.Index,
			})
			if err != nil {
				log.Fatalf("Error attaching %q TCX %s: %v", iface.Name, dir.name, err)
			}

			links = append(links, l)
		}
	}

	log.Printf("Starting on interface %q using TC (Traffic Control) eBPF mode", *ifname)

	return links
}

// startCgroup attaches eBPF programs to a specified cgroup for monitoring and control of socket
// creation and packet ingress/egress.
//
// This function checks if the CGroupSKB program type is supported by the kernel. If supported,
// it attaches the provided eBPF programs to the specified cgroup path, facilitating monitoring
// of socket creation and ingress/egress traffic within the cgroup.
//
// Parameters:
//
//	objs cgroupSkbObjects: Contains the eBPF programs, including those for socket creation and
//	                       ingress/egress packet handling.
//	cgroupPath string: The filesystem path to the target cgroup where the eBPF programs will be
//	                   attached.
//	links []link.Link: A slice of existing link.Link objects, to which the newly attached cgroup
//	                   links will be appended.
//
// Returns:
//
//	[]link.Link: The updated slice of link.Link objects, now including the newly attached cgroup
//	             links.
//
// cgroupCompat says which socket hooks startCgroup may attach.
type cgroupCompat struct {
	sockCreate  bool // sock_info can be filled: PID/comm attribution works
	sockRelease bool // cgroup/sock_release exists (5.9)
	taskHelper  bool // cgroup v1 ids come from the subsys[0] walk
}

// applyCgroupCompat adapts the cgroup spec to older kernels, where these
// program types lack helpers the BPF side uses (all present by 5.8):
//   - no bpf_get_current_task: clears task_helper_ok, dropping the cgroup v1
//     walk (bpf_skb_cgroup_id instead) and the socket's netns;
//   - no bpf_get_socket_cookie in cgroup/sock_create (5.4): clears
//     sock_cookie_ok, so the sock programs do nothing and stay unattached;
//   - no cgroup/sock_release hook (before 5.9): loads that program as a
//     sock_create one, never attached; sock_info then ages out by LRU.
func applyCgroupCompat(spec *ebpf.CollectionSpec) cgroupCompat {
	c := cgroupCompat{sockCreate: true, sockRelease: haveSockRelease(), taskHelper: true}

	if features.HaveProgramHelper(ebpf.CGroupSKB, asm.FnGetCurrentTask) != nil ||
		features.HaveProgramHelper(ebpf.CGroupSock, asm.FnGetCurrentTask) != nil {
		log.Printf("Kernel lacks bpf_get_current_task for cgroup programs: no cgroup v1 paths or netns in cgroup mode")
		setSpecFlag(spec, "task_helper_ok", 0)

		c.taskHelper = false
	}

	if features.HaveProgramHelper(ebpf.CGroupSock, asm.FnGetSocketCookie) != nil {
		log.Printf("Kernel lacks bpf_get_socket_cookie for cgroup/sock_create: no PID attribution in cgroup mode")
		setSpecFlag(spec, "sock_cookie_ok", 0)

		c.sockCreate, c.sockRelease = false, false
	}

	if !c.sockRelease {
		if p, ok := spec.Programs["cgroup_sock_release"]; ok && p != nil {
			p.AttachType = ebpf.AttachCGroupInetSockCreate
		}
	}

	return c
}

// setSpecFlag sets a u8 volatile const; fatal on failure, since a flag left
// set would make the load fail on the very kernels it exists for.
func setSpecFlag(spec *ebpf.CollectionSpec, name string, val uint8) {
	v, ok := spec.Variables[name]
	if !ok || v == nil {
		log.Fatalf("BPF variable %s missing", name)
	}

	err := v.Set(val)
	if err != nil {
		log.Fatalf("Unable to set %s: %v", name, err)
	}
}

// haveSockRelease reports whether the kernel accepts a program for the
// cgroup/sock_release hook (5.9); older kernels reject the attach type at
// load time.
func haveSockRelease() bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:       ebpf.CGroupSock,
		AttachType: ebpf.AttachCgroupInetSockRelease,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 1),
			asm.Return(),
		},
		License: "MIT",
	})
	if err != nil {
		return false
	}

	_ = prog.Close()

	return true
}

func startCgroup(objs cgroupSkbObjects, cgroupPath string, compat cgroupCompat, links []link.Link) []link.Link {
	var l link.Link

	// Fatal after an attach must detach first: log.Fatalf skips run's defers,
	// and before 5.7 a cgroup attach is legacy PROG_ATTACH, which outlives
	// the process.
	fatalf := func(format string, v ...any) {
		for _, l := range links {
			_ = l.Close()
		}

		log.Fatalf(format, v...)
	}

	err := features.HaveProgramType(ebpf.CGroupSKB)
	if errors.Is(err, ebpf.ErrNotSupported) {
		log.Fatalf("CgroupSKB not supported on this kernel")
	}

	if err != nil {
		log.Fatalf("Error checking CGroupSKB support: %v", err)
	}

	if compat.sockCreate {
		l, err = link.AttachCgroup(link.CgroupOptions{
			Program: objs.CgroupSockCreate,
			Attach:  ebpf.AttachCGroupInetSockCreate,
			Path:    cgroupPath,
		})
		if err != nil {
			fatalf("Error attaching CgroupSockCreate to %s: %v", cgroupPath, err)
		}

		links = append(links, l)
	}

	// Best-effort sock_release (kernel ≥5.9); LRU eviction is the fallback.
	switch {
	case compat.sockRelease:
		l, err = link.AttachCgroup(link.CgroupOptions{
			Program: objs.CgroupSockRelease,
			Attach:  ebpf.AttachCgroupInetSockRelease,
			Path:    cgroupPath,
		})
		if err != nil {
			log.Printf("Unable to attach CgroupSockRelease to %s: %v", cgroupPath, err)
		} else {
			links = append(links, l)
		}
	case compat.sockCreate:
		log.Printf("Kernel lacks cgroup/sock_release (needs 5.9): stale sockets age out of sock_info by LRU")
	}

	l, err = link.AttachCgroup(link.CgroupOptions{
		Program: objs.CgroupSkbIngress,
		Attach:  ebpf.AttachCGroupInetIngress,
		Path:    cgroupPath,
	})
	if err != nil {
		fatalf("Error attaching CgroupSkbIngress to %s: %v", cgroupPath, err)
	}

	links = append(links, l)

	l, err = link.AttachCgroup(link.CgroupOptions{
		Program: objs.CgroupSkbEgress,
		Attach:  ebpf.AttachCGroupInetEgress,
		Path:    cgroupPath,
	})
	if err != nil {
		fatalf("Error attaching CgroupSkbEgress to %s: %v", cgroupPath, err)
	}

	links = append(links, l)

	log.Printf("Starting on CGroup %s", cgroupPath)

	return links
}

// startCGroupTrace attaches a raw tracepoint eBPF program to a kernel tracepoint.
//
// This function checks if the RawTracepoint program type is supported by the kernel.
// If supported, it attaches the TraceCgroupMkdir eBPF program to the "cgroup_mkdir" tracepoint.
//
// The watcher only keeps the cgroup id→path cache warm, so neither an
// unsupported program type nor a failed attach is fatal: cGroupToPath falls
// back to walking the filesystem. Losing it costs walks, not correctness.
//
// Parameters:
//
//	objs cgroupObjects: Contains the eBPF programs, including the TraceCgroupMkdir program to be attached.
//	links []link.Link: A slice of existing link.Link objects to which the newly attached tracepoint link will be appended.
//
// Returns:
//
//	[]link.Link: The updated slice of link.Link objects, now including the newly attached tracepoint link.
func startCGroupTrace(objs cgroupObjects, links []link.Link) []link.Link {
	var l link.Link

	err := features.HaveProgramType(ebpf.RawTracepoint)
	if errors.Is(err, ebpf.ErrNotSupported) {
		log.Printf("RawTracepoint not supported on this kernel")

		return links
	}

	if err != nil {
		log.Fatalf("Error checking RawTracepoint support: %v", err)
	}

	l, err = link.AttachRawTracepoint(link.RawTracepointOptions{
		Program: objs.TraceCgroupMkdir,
		Name:    "cgroup_mkdir",
	})
	if err != nil {
		log.Printf("Unable to attach TraceCgroupMkdir raw tracepoint: %v", err)

		return links
	}

	links = append(links, l)

	return links
}

// startDrops attaches the kfree_skb tracepoint, which fires for every packet
// the kernel drops (consume_skb, the normal free, has its own tracepoint).
func startDrops(objs dropObjects, links []link.Link) []link.Link {
	l, err := link.Tracepoint("skb", "kfree_skb", objs.KfreeSkb, nil)
	if err != nil {
		log.Fatalf("Error attaching skb:kfree_skb tracepoint: %v", err)
	}

	return append(links, l)
}

// startConnFail attaches the failed-connection tracker (KProbes mode). The
// tracepoint is 4.16+; without it rows just carry no connFail.
func startConnFail(prog *ebpf.Program, links []link.Link) []link.Link {
	if aggregateTotalsOnly() {
		return links
	}

	l, err := link.Tracepoint("sock", "inet_sock_set_state", prog, nil)
	if err != nil {
		log.Printf("Warning: failed-connection tracking disabled: %v", err)

		return links
	}

	return append(links, l)
}

// startRetransmits attaches the TCP retransmit counter (KProbes mode) to the
// tcp:tcp_retransmit_skb tracepoint, raw so the program sees (sk, skb)
// unchanged across kernels. Without it TCP-RETX rows are simply absent.
func startRetransmits(prog *ebpf.Program, links []link.Link) []link.Link {
	l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "tcp_retransmit_skb", Program: prog})
	if err != nil {
		log.Printf("Warning: TCP retransmit counting disabled: %v", err)

		return links
	}

	return append(links, l)
}

// startNAT loads and attaches the --nat tracker, returning its link and a
// close function for its objects. A failure — most often the nf_nat module
// not being loaded — only loses the NAT annotation, so it is a warning and
// the capture runs on without it.
func startNAT() ([]link.Link, func()) {
	if !*trackNAT || aggregateTotalsOnly() { // a bare total has no rows to annotate
		return nil, func() {}
	}

	spec := loadAndPatchSpec("NAT", loadNat, 0)

	var objs natObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		log.Printf("Warning: --nat disabled, loading the NAT tracker failed: %v", err)

		return nil, func() {}
	}

	l, err := link.Kprobe("nf_nat_manip_pkt", objs.NfNatManipPkt, nil)
	if err != nil {
		_ = objs.Close()

		log.Printf("Warning: --nat disabled, attaching to nf_nat_manip_pkt failed (is the nf_nat module loaded?): %v", err)

		return nil, func() {}
	}

	natMap = objs.NatXlat

	return []link.Link{l}, func() { _ = objs.Close() }
}
