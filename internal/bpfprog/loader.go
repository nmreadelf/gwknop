package bpfprog

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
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
	Interface          string   // Single interface (backwards-compatible)
	Interfaces         []string // Multiple interfaces, e.g. []string{"eth0", "lo"}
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

type ifaceAttachment struct {
	ifaceName    string
	entryName    string
	attachMode   string
	tcxLink      link.Link
	clsactFilter *netlink.BpfFilter
}

// Program owns the loaded eBPF objects, TC attachments across one or more interfaces,
// and the shared ring buffer reader.
type Program struct {
	objs        gwknopObjects
	attachments []ifaceAttachment
	reader      *ringbuf.Reader
}

// Attach loads the eBPF program, configures maps, and attaches to all target interfaces' TC ingress.
func Attach(opts AttachOptions) (*Program, error) {
	ifaces := opts.Interfaces
	if len(ifaces) == 0 && opts.Interface != "" {
		ifaces = []string{opts.Interface}
	}
	if len(ifaces) == 0 {
		return nil, errors.New("bpfprog: at least one interface is required")
	}
	if opts.KnockPort == 0 {
		return nil, errors.New("bpfprog: knock_port must be > 0")
	}

	// Best-effort memlock rlimit removal for kernels < 5.11.
	_ = rlimit.RemoveMemlock()

	// Validate all target interfaces and their link-layer types upfront before loading BPF.
	type resolvedIface struct {
		name   string
		nlLink netlink.Link
		useL3  bool
	}
	resolved := make([]resolvedIface, 0, len(ifaces))
	for _, name := range ifaces {
		nlLink, err := netlink.LinkByName(name)
		if err != nil {
			return nil, fmt.Errorf("bpfprog: lookup interface %q: %w", name, err)
		}
		useL3, err := selectLinkLayerMode(nlLink.Attrs().EncapType)
		if err != nil {
			return nil, fmt.Errorf("bpfprog: interface %q: %w", name, err)
		}
		resolved = append(resolved, resolvedIface{name: name, nlLink: nlLink, useL3: useL3})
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

	for _, ri := range resolved {
		prog := p.objs.GwknopTcEth
		entryName := "gwknop_tc_eth"
		if ri.useL3 {
			prog = p.objs.GwknopTcL3
			entryName = "gwknop_tc_l3"
		}

		att := ifaceAttachment{
			ifaceName: ri.name,
			entryName: entryName,
		}
		ifIndex := ri.nlLink.Attrs().Index
		if !opts.ForceClsact {
			l, err := link.AttachTCX(link.TCXOptions{
				Interface: ifIndex,
				Program:   prog,
				Attach:    ebpf.AttachTCXIngress,
			})
			if err == nil {
				att.tcxLink = l
				att.attachMode = "tcx"
			} else {
				f, err2 := attachClsactFilter(ri.nlLink, prog)
				if err2 != nil {
					_ = p.Close()
					return nil, fmt.Errorf("bpfprog: interface %q attach tcx (%v) and clsact fallback (%w) both failed", ri.name, err, err2)
				}
				att.clsactFilter = f
				att.attachMode = "clsact"
			}
		} else {
			f, err := attachClsactFilter(ri.nlLink, prog)
			if err != nil {
				_ = p.Close()
				return nil, fmt.Errorf("bpfprog: interface %q attach clsact: %w", ri.name, err)
			}
			att.clsactFilter = f
			att.attachMode = "clsact"
		}
		p.attachments = append(p.attachments, att)
	}

	rd, err := ringbuf.NewReader(p.objs.SpaEvents)
	if err != nil {
		_ = p.Close()
		return nil, fmt.Errorf("bpfprog: open ringbuf reader: %w", err)
	}
	p.reader = rd

	return p, nil
}

// AttachMode returns a summary of attachment modes across interfaces.
func (p *Program) AttachMode() string {
	if len(p.attachments) == 0 {
		return ""
	}
	if len(p.attachments) == 1 {
		return p.attachments[0].attachMode
	}
	parts := make([]string, len(p.attachments))
	for i, a := range p.attachments {
		parts[i] = a.ifaceName + ":" + a.attachMode
	}
	return strings.Join(parts, ",")
}

// EntryName returns a summary of entry program names across interfaces.
func (p *Program) EntryName() string {
	if len(p.attachments) == 0 {
		return ""
	}
	if len(p.attachments) == 1 {
		return p.attachments[0].entryName
	}
	parts := make([]string, len(p.attachments))
	for i, a := range p.attachments {
		parts[i] = a.ifaceName + ":" + a.entryName
	}
	return strings.Join(parts, ",")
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

// Close detaches only gwknop's own TC hooks (never deleting shared clsact qdiscs) and releases all resources.
func (p *Program) Close() error {
	var errs []error
	if p.reader != nil {
		if err := p.reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			errs = append(errs, err)
		}
		p.reader = nil
	}
	for i := range p.attachments {
		att := &p.attachments[i]
		if att.tcxLink != nil {
			if err := att.tcxLink.Close(); err != nil {
				errs = append(errs, err)
			}
			att.tcxLink = nil
		}
		if att.clsactFilter != nil {
			if err := netlink.FilterDel(att.clsactFilter); err != nil && !errors.Is(err, syscall.ENOENT) {
				errs = append(errs, err)
			}
			att.clsactFilter = nil
		}
	}
	p.attachments = nil
	if err := p.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func attachClsactFilter(nlLink netlink.Link, prog *ebpf.Program) (*netlink.BpfFilter, error) {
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
		return nil, fmt.Errorf("add clsact qdisc: %w", err)
	}

	// Remove any stale gwknop filter left behind by a previous SIGKILL/crash.
	if err := cleanupStaleClsactFilter(nlLink); err != nil {
		return nil, fmt.Errorf("cleanup stale clsact filter: %w", err)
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
		return nil, fmt.Errorf("add clsact bpf filter: %w", err)
	}

	return filter, nil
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
