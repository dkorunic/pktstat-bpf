// @license
// Copyright (C) 2025  Dinko Korunic
//
// SPDX-License-Identifier: MIT

//nolint:mnd
package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const (
	naviText = `[white]↑/k[-] up • [white]↓/j[-] down • [white]q/x[-] exit • [white]r[-] redraw & jump on top • [white]0[-] sort by bitrate • [white]1[-] sort by packets • [white]2[-] sort by bytes • [white]3[-] sort by source IP • [white]4[-] sort by dest IP • [white]5[-] sort by proto • [white]6[-] sort by l7 • [white]p[-] pause • [white]a[-] cycle grouping • [white]/[-] filter (Enter apply, Esc clear)`
)

// sortFuncs maps the atomic sort index to the corresponding sort function;
// the digit key that selects each is its index.
var sortFuncs = [...]func([]statEntry){
	bitrateSort,  // 0
	packetSort,   // 1
	bytesSort,    // 2
	srcIPSort,    // 3
	dstIPSort,    // 4
	protoSort,    // 5
	appProtoSort, // 6
}

// aggHeaders are the column titles of the grouped view; it reuses the
// per-flow table's leading cells and blanks the rest.
var aggHeaders = [...]string{"key", "bitrate", "pps", "packets", "bytes", "flows"}

// tuiState is the view state shared between the input handler (tview
// goroutine) and the table updater goroutine.
type tuiState struct {
	textFilter atomic.Pointer[string] // lowercased substring; "" = none
	sortIdx    atomic.Int32
	aggIdx     atomic.Int32 // index into aggregateKeys(); -1 = per-flow view
	paused     atomic.Bool

	// readMu is held while the updater reads the BPF maps. drawTUI takes it
	// after closing done, so run's deferred close of the maps can never land
	// mid-read ("bad file descriptor"). The updater cannot simply be joined:
	// once Run returns, its pending QueueUpdateDraw blocks forever.
	readMu sync.Mutex
}

// drawTUI displays an interactive table of per-flow (or, after 'a', grouped)
// packet statistics, refreshed every --refresh. Keys are listed in naviText.
func drawTUI(pktCount, l7, totalCount *ebpf.Map, startTime time.Time) {
	app := tview.NewApplication()

	st := &tuiState{}
	st.textFilter.Store(new(""))
	st.aggIdx.Store(-1)

	aggKeys := aggregateKeys()
	if *aggregateBy != "" {
		st.aggIdx.Store(int32(slices.Index(aggKeys, *aggregateBy))) //nolint:gosec // tiny fixed table
	}

	statsTable := tview.NewTable().
		SetBorders(true).
		SetSelectable(true, false).
		Select(0, 0).
		SetFixed(1, 1)

	statsTable.SetTitle("Network traffic monitor").
		SetTitleAlign(tview.AlignLeft).
		SetBorder(true)

	filterInput := tview.NewInputField().
		SetLabel("filter: ").
		SetFieldWidth(0)

	infoView := tview.NewTextView().
		SetTextColor(tcell.ColorYellow)

	var modeText string

	switch {
	case *useDrops:
		modeText = "Drops mode: packets the kernel dropped, per flow and drop reason"
	case *useCGroup != "":
		modeText = "CGroup eBPF mode w/ partial PID and comm tracking"
	case *useKProbes:
		modeText = "KProbes eBPF mode w/ PID and comm tracking"
	case *useXDP:
		modeText = fmt.Sprintf("XDP (eXpress Data Path) eBPF mode %v on interface %v, only ingress stats",
			*xdpMode, *ifname)
	default:
		modeText = fmt.Sprintf("TC (Traffic Control) eBPF mode on interface %v", *ifname)
	}

	// Only touched on the tview goroutine: by input handlers and draw closures.
	var (
		lastLoss     float64
		lastHalfOpen string
	)

	updateInfo := func(loss float64, halfOpen string) {
		lastLoss, lastHalfOpen = loss, halfOpen

		status := "view: flows"
		if i := st.aggIdx.Load(); i >= 0 {
			status = "view: grouped by " + aggKeys[i]
		}

		if f := *st.textFilter.Load(); f != "" {
			status += " • filter: " + f
		}

		if st.paused.Load() {
			status += " • PAUSED"
		}

		if loss > lossWarnShare {
			status += fmt.Sprintf(" • %.1f%% of bytes unattributed (LRU eviction, raise --max-entries)", 100*loss)
		}

		if halfOpen != "" {
			status += " • " + halfOpen
		}

		infoView.SetText(modeText + "\n" + status)
	}
	updateInfo(0, "")

	statsTable.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch r := event.Rune(); r {
		case '0', '1', '2', '3', '4', '5', '6':
			st.sortIdx.Store(r - '0')

			statsTable.Select(0, 0)
		case 'p', 'P':
			st.paused.Store(!st.paused.Load())
			updateInfo(lastLoss, lastHalfOpen)
		case 'a', 'A':
			// Cycle per-flow → each grouping key → back to per-flow.
			next := st.aggIdx.Load() + 1
			if int(next) >= len(aggKeys) {
				next = -1
			}

			st.aggIdx.Store(next)
			statsTable.Select(0, 0)
			updateInfo(lastLoss, lastHalfOpen)
		case '/':
			app.SetFocus(filterInput)

			return nil
		case 'q', 'x', 'Q', 'X':
			app.Stop()
		case 'r', 'R':
			statsTable.Select(0, 0)
			app.ForceDraw()
		}

		return event
	})

	filterInput.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEscape {
			filterInput.SetText("")
		}

		f := strings.ToLower(strings.TrimSpace(filterInput.GetText()))
		st.textFilter.Store(&f)
		statsTable.Select(0, 0)
		updateInfo(lastLoss, lastHalfOpen)
		app.SetFocus(statsTable)
	})

	naviView := tview.NewTextView().
		SetTextColor(tcell.ColorDimGray).
		SetWrap(true).
		SetWordWrap(true).
		SetDynamicColors(true)
	naviView.SetText(naviText)

	grid := tview.NewGrid().SetRows(2, 0, 1, 3).
		AddItem(infoView, 0, 0, 1, 1, 0, 0, false).
		AddItem(statsTable, 1, 0, 1, 1, 0, 0, true).
		AddItem(filterInput, 2, 0, 1, 1, 0, 0, false).
		AddItem(naviView, 3, 0, 1, 1, 0, 0, false)

	// Closed when app.Run() returns so the updater goroutine can exit.
	done := make(chan struct{})

	go updateStatsTable(app, statsTable, st, updateInfo, pktCount, l7, totalCount, startTime, done)

	// tcell turns Ctrl-C into a key event, but a SIGTERM/SIGHUP (kill, closed
	// ssh session) would otherwise end the process with the terminal still in
	// raw mode. Stopping the app lets Run restore it before run's defers.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	defer signal.Stop(sigCh)

	go func() {
		select {
		case <-sigCh:
			app.Stop()
		case <-done:
		}
	}()

	_ = app.SetRoot(grid, true).
		SetFocus(statsTable).
		Run()

	close(done)

	// Wait out an in-flight map read; later ones see done and return.
	st.readMu.Lock()
	defer st.readMu.Unlock()
}

// rowMatchesText reports whether any displayed field of e contains needle
// (already lowercased). Allocates per row, which is fine at TUI refresh rates.
// Absent fields are blank, not "invalid IP" (an L2 row's) or "0" (no pid).
func rowMatchesText(e statEntry, needle string) bool {
	addr := func(a netip.Addr) string {
		if !a.IsValid() {
			return ""
		}

		return a.String()
	}

	pid, sport, dport := "", "", ""
	if e.Pid > 0 {
		pid = strconv.FormatInt(int64(e.Pid), 10)
	}

	if hasL4Ports(e.Proto) { // elsewhere the slots hold type/SPI/flags
		sport, dport = strconv.FormatUint(uint64(e.SrcPort), 10), strconv.FormatUint(uint64(e.DstPort), 10)
	}

	for _, f := range [...]string{
		addr(e.SrcIP), addr(e.DstIP), e.SrcHost, e.DstHost, e.SrcMAC, e.DstMAC,
		e.Proto, e.AppProto, e.Reason, e.Iface, netnsLabel(e), e.Comm, e.CGroup, sport, dport, pid,
	} {
		if strings.Contains(strings.ToLower(f), needle) {
			return true
		}
	}

	return false
}

// updateStatsTable starts a loop that reads the BPF map and pushes table
// updates to the tview goroutine until done is closed.
//
// Allocation strategy:
//   - statsBufs is a 2-slot rotation; processMap reuses the slot's backing
//     array via the `buf` reuse hint, so steady-state snapshots are alloc-free.
//   - slotMu[i] guards the buffer in statsBufs[i] across the boundary between
//     "processMap is writing it" and "the most recent draw closure is still
//     reading it". This closes a race where, under a slow draw or two-tick
//     backlog, the next processMap would re-truncate the backing array
//     mid-render (listMapBatch does `buf[:0]` then appends).
//   - headerCells / bodyCells are lazily-grown tview cell pools, reused
//     across redraws. When the body row count shrinks we detach the surplus
//     rows from the table (RemoveRow from the bottom up) but keep them in
//     the pool for re-attachment if N grows again.
//
// Columns: bitrate, packets, bytes, proto, l7, dir, src, dst, type/spi/inner/opcode,
// code/flags/version, plus pid/comm/cgroup when --kprobes or --cgroup is set.
// The grouped view reuses the leading cells for aggHeaders and blanks the rest.
func updateStatsTable(app *tview.Application, table *tview.Table, st *tuiState, updateInfo func(float64, string),
	pktCount, l7, totalCount *ebpf.Map, startTime time.Time, done <-chan struct{},
) {
	ticker := time.NewTicker(*refresh)
	defer ticker.Stop()

	// Last three columns only emitted under --kprobes / --cgroup.
	headers := []string{
		"bitrate",
		"packets",
		"bytes",
		"proto",
		"l7",
		"dir",
		"src",
		"dst",
		"type",
		"code",
		"pid",
		"comm",
		"cgroup",
		netnsKey,
	}

	// Drop pid/comm/cgroup/netns columns when not in --kprobes / --cgroup mode.
	if !processInfoMode() {
		headers = headers[:10]

		// TC egress rows carry the sending socket's cgroup.
		if tcCgroups {
			headers = append(headers, "cgroup")
		}
	}

	// Drops have no L7 or direction; those columns show reason and netns.
	if dropsView {
		headers[4], headers[5] = "reason", netnsKey
	}

	// Hoisted: flags are immutable after startup.
	showProcInfo := processInfoMode()
	aggKeys := aggregateKeys()

	// 2-slot rotation; slotMu[i] is held from processMap-write until draw-done.
	var statsBufs [2][]statEntry
	var slotMu [2]sync.Mutex
	bufIdx := 0

	// Lazy cell pools; prevBodyRows tracks rows currently attached.
	var (
		headerCells  []*tview.TableCell
		bodyCells    [][]*tview.TableCell
		prevBodyRows int
	)

	numCols := len(headers)

	for {
		if st.paused.Load() {
			select {
			case <-ticker.C:
				continue
			case <-done:
				return
			}
		}

		// Block until previous draw finishes; drops ticks rather than tearing snapshot.
		slotMu[bufIdx].Lock()

		// Read off the tview goroutine so it isn't blocked on the syscall. The
		// total goes first so ongoing traffic cannot fake an eviction loss.
		st.readMu.Lock()

		select {
		case <-done:
			st.readMu.Unlock()
			slotMu[bufIdx].Unlock()

			return
		default:
		}

		total, totalErr := readTotals(totalCount, startTime)
		snapshot, _ := processMap(pktCount, l7, startTime, sortFuncs[st.sortIdx.Load()], statsBufs[bufIdx])

		st.readMu.Unlock()

		var loss float64
		if totalErr == nil {
			loss = unattributedShare(total.Bytes, snapshot)
		}

		halfOpen := halfOpenSummary(snapshot)

		snapshot = filterRows(snapshot, flowFilter)
		if needle := *st.textFilter.Load(); needle != "" {
			snapshot = filterRows(snapshot, func(e statEntry) bool { return rowMatchesText(e, needle) })
		}

		statsBufs[bufIdx] = snapshot

		var aggRows []aggEntry

		if i := st.aggIdx.Load(); i >= 0 {
			keyOf, _ := aggKeyFunc(aggKeys[i])
			aggRows = aggregateStats(snapshot, keyOf, runDuration(startTime))
			sortAgg(aggRows, st.sortIdx.Load())
			aggRows = topRows(aggRows, *topN)
		}

		shown := topRows(snapshot, *topN)

		thisBuf := bufIdx
		bufIdx ^= 1

		// Skip queuing a draw if the app stopped during processMap.
		select {
		case <-done:
			slotMu[thisBuf].Unlock()
			return
		default:
		}

		app.QueueUpdateDraw(func() {
			defer slotMu[thisBuf].Unlock()

			updateInfo(loss, halfOpen)

			// Build header cells once; their text follows the current view.
			if headerCells == nil {
				headerCells = make([]*tview.TableCell, numCols)
				for i := range headers {
					headerCells[i] = &tview.TableCell{
						NotSelectable:   true,
						Align:           tview.AlignLeft,
						Color:           tcell.ColorLightYellow,
						BackgroundColor: tcell.ColorDefault,
						Attributes:      tcell.AttrBold,
					}
					table.SetCell(0, i, headerCells[i])
				}
			}

			for i := range headerCells {
				switch {
				case aggRows == nil:
					headerCells[i].Text = headers[i]
				case i < len(aggHeaders):
					headerCells[i].Text = aggHeaders[i]
				default:
					headerCells[i].Text = ""
				}
			}

			n := len(shown)
			if aggRows != nil {
				n = len(aggRows)
			}

			// Reused per row to avoid per-tick string allocations.
			var addrBuf []byte

			for i := range n {
				switch {
				case i >= len(bodyCells):
					row := make([]*tview.TableCell, numCols)
					for c := range row {
						row[c] = tview.NewTableCell("").
							SetTextColor(tcell.ColorWhite).
							SetExpansion(1)
						table.SetCell(i+1, c, row[c])
					}
					bodyCells = append(bodyCells, row)
				case i >= prevBodyRows:
					// Re-attach a row detached by an earlier shrink.
					for c, cell := range bodyCells[i] {
						table.SetCell(i+1, c, cell)
					}
				}

				if aggRows != nil {
					fillAggRow(bodyCells[i], aggRows[i])
				} else {
					addrBuf = fillFlowRow(bodyCells[i], shown[i], showProcInfo, addrBuf)
				}
			}

			// Detach surplus rows; cells stay pooled for later re-attach.
			for r := prevBodyRows; r > n; r-- {
				table.RemoveRow(r)
			}

			prevBodyRows = n
		})

		select {
		case <-ticker.C:
		case <-done:
			return
		}
	}
}

// sortAgg applies the TUI sort key to grouped rows. Groups have no addresses
// or protocol of their own, so keys 3–6 (the by-name sorts) order by the
// group key; 1 sorts by packets; 0 and 2 keep aggregateStats' bytes order,
// which is also bitrate order since every group shares one duration.
func sortAgg(rows []aggEntry, idx int32) {
	switch {
	case idx == 1:
		slices.SortStableFunc(rows, func(a, b aggEntry) int { return cmp.Compare(b.Packets, a.Packets) })
	case idx >= 3:
		slices.SortStableFunc(rows, func(a, b aggEntry) int { return strings.Compare(a.Key, b.Key) })
	}
}

// fillAggRow renders one grouped row into the leading cells and blanks the rest.
func fillAggRow(row []*tview.TableCell, a aggEntry) {
	row[0].Text = a.Key
	row[1].Text = formatBitrate(a.Bitrate)
	row[2].Text = strconv.FormatFloat(a.Pps, 'f', 2, 64)
	row[3].Text = strconv.FormatUint(a.Packets, 10)
	row[4].Text = strconv.FormatUint(a.Bytes, 10)
	row[5].Text = ""

	if a.Flows != nil {
		row[5].Text = strconv.FormatUint(*a.Flows, 10)
	}

	for _, c := range row[len(aggHeaders):] {
		c.Text = ""
	}
}

// fillFlowRow renders one per-flow row. addrBuf is scratch space returned for
// reuse by the next row.
func fillFlowRow(row []*tview.TableCell, v statEntry, showProcInfo bool, addrBuf []byte) []byte {
	row[0].Text = formatBitrate(v.Bitrate)
	row[1].Text = strconv.FormatUint(v.Packets, 10)
	row[2].Text = strconv.FormatUint(v.Bytes, 10)
	row[3].Text = v.Proto
	row[4].Text = v.AppProto
	row[5].Text = v.Dir

	if dropsView {
		row[4].Text = v.Reason
		row[5].Text = netnsLabel(v)
	}

	switch v.Proto {
	case protoICMPv4, protoICMPv6:
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		row[6].Text = string(addrBuf)
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		row[7].Text = string(addrBuf)
		row[8].Text = strconv.Itoa(int(v.SrcPort))
		row[9].Text = strconv.Itoa(int(v.DstPort))
	case protoESP, protoAH:
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		row[6].Text = string(addrBuf)
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		row[7].Text = string(addrBuf)
		spi := uint32(v.SrcPort)<<16 | uint32(v.DstPort)
		addrBuf = append(addrBuf[:0], '0', 'x')
		addrBuf = strconv.AppendUint(addrBuf, uint64(spi), 16)
		row[8].Text = string(addrBuf)
		row[9].Text = ""
	case protoGRE:
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		row[6].Text = string(addrBuf)
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		row[7].Text = string(addrBuf)
		row[8].Text = etherTypeName(v.SrcPort)
		addrBuf = append(addrBuf[:0], '0', 'x')
		addrBuf = appendHex16(addrBuf, v.DstPort)
		row[9].Text = string(addrBuf)
	case protoOSPF:
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		row[6].Text = string(addrBuf)
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		row[7].Text = string(addrBuf)
		row[8].Text = ospfTypeName(v.SrcPort)
		addrBuf = append(addrBuf[:0], 'v')
		addrBuf = strconv.AppendUint(addrBuf, uint64(v.DstPort), 10)
		row[9].Text = string(addrBuf)
	case protoIGMP:
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		row[6].Text = string(addrBuf)
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		row[7].Text = string(addrBuf)
		row[8].Text = igmpTypeName(v.SrcPort)
		row[9].Text = ""

		if v.DstPort != 0 {
			addrBuf = append(addrBuf[:0], 'v')
			addrBuf = strconv.AppendUint(addrBuf, uint64(v.DstPort), 10)
			row[9].Text = string(addrBuf)
		}
	case protoARP:
		addrBuf = v.SrcIP.AppendTo(addrBuf[:0])
		row[6].Text = string(addrBuf)
		addrBuf = v.DstIP.AppendTo(addrBuf[:0])
		row[7].Text = string(addrBuf)
		row[8].Text = arpOpName(v.SrcPort)
		row[9].Text = ""
	case protoL2:
		row[6].Text = v.SrcMAC
		row[7].Text = v.DstMAC
		row[8].Text = l2TypeName(v.SrcPort, v.DstPort)
		row[9].Text = ""
	default:
		addrBuf = appendHostOrAddr(addrBuf[:0], v.SrcHost, v.SrcIP)
		addrBuf = append(addrBuf, ':')
		addrBuf = strconv.AppendUint(addrBuf, uint64(v.SrcPort), 10)
		row[6].Text = string(addrBuf)

		addrBuf = appendHostOrAddr(addrBuf[:0], v.DstHost, v.DstIP)
		addrBuf = append(addrBuf, ':')
		addrBuf = strconv.AppendUint(addrBuf, uint64(v.DstPort), 10)
		row[7].Text = string(addrBuf)

		row[8].Text = ""
		row[9].Text = ""
	}

	if showProcInfo {
		pidStr := ""
		if v.Pid > 0 {
			pidStr = strconv.FormatInt(int64(v.Pid), 10)
		}

		row[10].Text = pidStr
		row[11].Text = v.Comm
		row[12].Text = v.CGroup
		row[13].Text = netnsLabel(v)
	} else if tcCgroups {
		row[10].Text = v.CGroup
	}

	return addrBuf
}

// appendHostOrAddr appends the --resolve name when there is one (the TUI has
// no room for both), else the address.
func appendHostOrAddr(b []byte, host string, a netip.Addr) []byte {
	if host != "" {
		return append(b, host...)
	}

	return a.AppendTo(b)
}
