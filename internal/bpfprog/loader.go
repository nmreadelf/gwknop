package bpfprog

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/kongsys/gwknop/internal/spa"
)

const (
	// Dedicated TC clsact filter handle and priority used for safe cleanup/replacement.
	ClsactFilterHandle   uint32 = 0x67770001
	ClsactFilterPriority uint16 = 0x6777
	ClsactFilterName            = "gwknop"
)

// AttachOptions configures eBPF program loading and TC attachment.
type AttachOptions struct {
	Interface          string
	KnockPort          uint16
	SrcRateLimitPPS    uint32
	GlobalRateLimitPPS uint32
	// ForceClsact forces the clsact netlink filter path even on kernels >= 6.6 (useful for testing).
	ForceClsact bool
}

// Event is a pre-filtered SPA knock packet delivered from the kernel ring buffer.
type Event struct {
	SrcIP   netip.Addr
	Payload []byte
}

// Stats holds per-CPU aggregated kernel drop/rx counters.
type Stats struct {
	RxKnock            uint64
	DropBadLen         uint64
	DropSrcRateLimit   uint64
	DropGlobalRateLimit uint64
	DropRingbufFull    uint64
}

// Program owns the loaded eBPF objects, TC attachment, and ring buffer reader.
type Program struct {
	objs        gwknopObjects
	tcxLink     link.Link
	clsactIface int
	clsactFilter *netlink.BpfFilter
	reader      *ringbuf.Reader
	attachMode  string
	entryName   string
}

// Attach loads the eBPF program, configures maps, and attaches to the target interface's TC ingress.
func Attach(opts AttachOptions) (*Program, error) {
	if opts.Interface == "" {
		return nil, errors.New("bpfprog: interface is required")
	}
	if opts.KnockPort == 0 {
		return nil, errors.New("bpfprog: knock_port must be > 0")
	}

	// Best-effort memlock rlimit removal for kernels < 5.11.
	_ = rlimit.RemoveMemlock()

	nlLink, err := netlink.LinkByName(opts.Interface)
	if err != nil {
		return nil, fmt.Errorf("bpfprog: lookup interface %q: %w", opts.Interface, err)
	}

	useL3, err := selectLinkLayerMode(nlLink.Attrs().EncapType)
	if err != nil {
		return nil, fmt.Errorf("bpfprog: interface %q: %w", opts.Interface, err)
	}

	p := &Program{}
	if err := loadGwknopObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("bpfprog: load eBPF objects: %w", err)
	}

	// Populate config_map.
	cfg := gwknopGwknopConfig{
		KnockPortBe:   htons(opts.KnockPort),
		LenV1Src:      spa.PacketSizeObserved,
		LenV1Ip:       spa.PacketSizeExplicit,
		SrcCostNs:     ppsToCostNs(opts.SrcRateLimitPPS),
		SrcBurstNs:    ppsToBurstNs(opts.SrcRateLimitPPS),
		GlobalCostNs:  ppsToCostNs(opts.GlobalRateLimitPPS),
		GlobalBurstNs: ppsToBurstNs(opts.GlobalRateLimitPPS),
	}
	var zero uint32
	if err := p.objs.ConfigMap.Update(zero, cfg, ebpf.UpdateAny); err != nil {
		_ = p.objs.Close()
		return nil, fmt.Errorf("bpfprog: update config_map: %w", err)
	}

	prog := p.objs.GwknopTcEth
	p.entryName = "gwknop_tc_eth"
	if useL3 {
		prog = p.objs.GwknopTcL3
		p.entryName = "gwknop_tc_l3"
	}

	ifIndex := nlLink.Attrs().Index
	if !opts.ForceClsact {
		l, err := link.AttachTCX(link.TCXOptions{
			Interface: ifIndex,
			Program:   prog,
			Attach:    ebpf.AttachTCXIngress,
		})
		if err == nil {
			p.tcxLink = l
			p.attachMode = "tcx"
		} else {
			// Fallback to clsact netlink filter on kernels without tcx support.
			if err2 := p.attachClsact(nlLink, prog); err2 != nil {
				_ = p.objs.Close()
				return nil, fmt.Errorf("bpfprog: attach tcx (%v) and clsact fallback (%w) both failed", err, err2)
			}
			p.attachMode = "clsact"
		}
	} else {
		if err := p.attachClsact(nlLink, prog); err != nil {
			_ = p.objs.Close()
			return nil, fmt.Errorf("bpfprog: attach clsact: %w", err)
		}
		p.attachMode = "clsact"
	}

	rd, err := ringbuf.NewReader(p.objs.SpaEvents)
	if err != nil {
		_ = p.Close()
		return nil, fmt.Errorf("bpfprog: open ringbuf reader: %w", err)
	}
	p.reader = rd

	return p, nil
}

// AttachMode returns "tcx" or "clsact".
func (p *Program) AttachMode() string {
	return p.attachMode
}

// EntryName returns "gwknop_tc_eth" or "gwknop_tc_l3".
func (p *Program) EntryName() string {
	return p.entryName
}

// ReadEvent blocks until the next SPA knock event arrives or the reader is closed.
func (p *Program) ReadEvent() (Event, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return Event{}, err
	}
	if len(rec.RawSample) < 20 {
		return Event{}, fmt.Errorf("bpfprog: truncated ringbuf sample (%d bytes)", len(rec.RawSample))
	}

	family := rec.RawSample[0]
	payloadLen := binary.LittleEndian.Uint16(rec.RawSample[2:4])
	if int(20+payloadLen) > len(rec.RawSample) {
		return Event{}, fmt.Errorf("bpfprog: invalid payload_len %d in sample of %d bytes", payloadLen, len(rec.RawSample))
	}

	var srcIP netip.Addr
	switch family {
	case spa.FamilyIPv4:
		srcIP = netip.AddrFrom4([4]byte(rec.RawSample[4:8]))
	case spa.FamilyIPv6:
		srcIP = netip.AddrFrom16([16]byte(rec.RawSample[4:20]))
	default:
		return Event{}, fmt.Errorf("bpfprog: unknown address family %d", family)
	}

	payload := make([]byte, payloadLen)
	copy(payload, rec.RawSample[20:20+payloadLen])

	return Event{
		SrcIP:   srcIP,
		Payload: payload,
	}, nil
}

// Stats aggregates per-CPU counters from stats_map.
func (p *Program) Stats() (Stats, error) {
	readIdx := func(idx uint32) (uint64, error) {
		var perCPU []uint64
		if err := p.objs.StatsMap.Lookup(idx, &perCPU); err != nil {
			return 0, err
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		return sum, nil
	}

	var st Stats
	var err error
	if st.RxKnock, err = readIdx(0); err != nil {
		return st, err
	}
	if st.DropBadLen, err = readIdx(1); err != nil {
		return st, err
	}
	if st.DropSrcRateLimit, err = readIdx(2); err != nil {
		return st, err
	}
	if st.DropGlobalRateLimit, err = readIdx(3); err != nil {
		return st, err
	}
	if st.DropRingbufFull, err = readIdx(4); err != nil {
		return st, err
	}
	return st, nil
}

// Close detaches only gwknop's own TC hook (never deleting shared clsact qdisc) and releases all resources.
func (p *Program) Close() error {
	var errs []error
	if p.reader != nil {
		if err := p.reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			errs = append(errs, err)
		}
		p.reader = nil
	}
	if p.tcxLink != nil {
		if err := p.tcxLink.Close(); err != nil {
			errs = append(errs, err)
		}
		p.tcxLink = nil
	}
	if p.clsactFilter != nil {
		if err := netlink.FilterDel(p.clsactFilter); err != nil && !errors.Is(err, syscall.ENOENT) {
			errs = append(errs, err)
		}
		p.clsactFilter = nil
	}
	if err := p.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (p *Program) attachClsact(nlLink netlink.Link, prog *ebpf.Program) error {
	ifIndex := nlLink.Attrs().Index

	// Ensure clsact qdisc exists; ignore EEXIST. Never delete clsact on Close.
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: ifIndex,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscAdd(qdisc); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("add clsact qdisc: %w", err)
	}

	// Remove any stale gwknop filter left behind by a previous SIGKILL/crash.
	if err := cleanupStaleClsactFilter(nlLink); err != nil {
		return fmt.Errorf("cleanup stale clsact filter: %w", err)
	}

	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: ifIndex,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    ClsactFilterHandle,
			Protocol:  unix.ETH_P_ALL,
			Priority:  ClsactFilterPriority,
		},
		Fd:           prog.FD(),
		Name:         ClsactFilterName,
		DirectAction: true,
	}
	if err := netlink.FilterAdd(filter); err != nil {
		return fmt.Errorf("add clsact bpf filter: %w", err)
	}

	p.clsactIface = ifIndex
	p.clsactFilter = filter
	return nil
}

func cleanupStaleClsactFilter(nlLink netlink.Link) error {
	filters, err := netlink.FilterList(nlLink, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return err
	}
	for _, f := range filters {
		attrs := f.Attrs()
		if attrs.Handle == ClsactFilterHandle && attrs.Priority == ClsactFilterPriority {
			if err := netlink.FilterDel(f); err != nil && !errors.Is(err, syscall.ENOENT) {
				return err
			}
		}
	}
	return nil
}

func selectLinkLayerMode(encapType string) (useL3 bool, err error) {
	switch encapType {
	case "ether", "loopback":
		return false, nil
	case "none", "ppp", "rawip":
		return true, nil
	default:
		return false, fmt.Errorf("unsupported link layer encap type %q", encapType)
	}
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.LittleEndian.Uint16(b[:])
}

func ppsToCostNs(pps uint32) uint64 {
	if pps == 0 {
		return 0
	}
	return 1_000_000_000 / uint64(pps)
}

func ppsToBurstNs(pps uint32) uint64 {
	if pps == 0 {
		return 0
	}
	// 1-second burst capacity (or at least 2x token cost if pps == 1).
	cost := ppsToCostNs(pps)
	burst := uint64(1_000_000_000)
	if cost*2 > burst {
		burst = cost * 2
	}
	return burst
}
