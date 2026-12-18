package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/kongsys/gwknop/internal/backend"
	"github.com/kongsys/gwknop/internal/bpfprog"
	"github.com/kongsys/gwknop/internal/config"
	"github.com/kongsys/gwknop/internal/replay"
	"github.com/kongsys/gwknop/internal/spa"
)

type activeProfile struct {
	cfg     config.ProfileConfig
	backend backend.Backend
}

// Daemon coordinates eBPF knock capture, SPA verification, persistent replay protection,
// and firewall IP set updates.
type Daemon struct {
	cfg      *config.Config
	logger   *slog.Logger
	profiles map[uint32]*activeProfile
	replay   *replay.Store
	bpf      *bpfprog.Program
}

// New validates all backends, opens the persistent replay store, and attaches the eBPF program.
func New(ctx context.Context, cfg *config.Config, logger *slog.Logger) (*Daemon, error) {
	if logger == nil {
		logger = slog.Default()
	}

	d := &Daemon{
		cfg:      cfg,
		logger:   logger,
		profiles: make(map[uint32]*activeProfile, len(cfg.Profiles)),
	}

	// 1. Initialize and validate all profile backends first (fail-fast).
	for _, pcfg := range cfg.Profiles {
		var be backend.Backend
		var err error
		switch pcfg.Backend.Type {
		case "nftables":
			be, err = backend.NewNFTablesBackend(backend.NFTablesConfig{
				Table: pcfg.Backend.Table,
				SetV4: pcfg.Backend.SetV4,
				SetV6: pcfg.Backend.SetV6,
			})
		case "ipset":
			be, err = backend.NewIPSetBackend(backend.IPSetConfig{
				SetV4: pcfg.Backend.SetV4,
				SetV6: pcfg.Backend.SetV6,
			})
		default:
			err = fmt.Errorf("unsupported backend type %q", pcfg.Backend.Type)
		}
		if err != nil {
			return nil, fmt.Errorf("daemon: init backend for profile %q: %w", pcfg.Name, err)
		}
		if err := be.Validate(ctx); err != nil {
			return nil, fmt.Errorf("daemon: validate backend for profile %q: %w", pcfg.Name, err)
		}
		d.profiles[pcfg.ID] = &activeProfile{
			cfg:     pcfg,
			backend: be,
		}
	}

	// 2. Open persistent WAL replay store.
	rs, err := replay.Open(replay.Options{
		Path:       cfg.ReplayStore.Path,
		MaxEntries: cfg.ReplayStore.MaxEntries,
		OnWarn: func(msg string) {
			logger.Warn("replay store warning", "msg", msg)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("daemon: open replay store: %w", err)
	}
	d.replay = rs

	// 3. Load and attach eBPF TC ingress program on all configured interfaces.
	prog, err := bpfprog.Attach(bpfprog.AttachOptions{
		Interfaces:         cfg.ResolvedInterfaces,
		KnockPort:          cfg.KnockPort,
		SrcRateLimitPPS:    cfg.SrcRateLimitPPS,
		GlobalRateLimitPPS: cfg.GlobalRateLimitPPS,
		ForceClsact:        cfg.ForceClsact,
	})
	if err != nil {
		_ = rs.Close()
		return nil, fmt.Errorf("daemon: attach eBPF: %w", err)
	}
	d.bpf = prog

	logger.Info("gwknopd started",
		"interfaces", cfg.ResolvedInterfaces,
		"knock_port", cfg.KnockPort,
		"attach_mode", prog.AttachMode(),
		"entry", prog.EntryName(),
		"profiles", len(d.profiles),
		"replay_active", rs.ActiveCount(),
	)

	return d, nil
}

// Run consumes SPA knock events until ctx is canceled, then shuts down cleanly.
func (d *Daemon) Run(ctx context.Context) error {
	const (
		workerCount = 2
		queueSize   = 256
	)

	events := make(chan bpfprog.Event, queueSize)
	var wg sync.WaitGroup

	// Bounded workers process events; ringbuf applies backpressure when queue is full.
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ev := range events {
				d.handleEvent(ctx, ev)
			}
		}()
	}

	// Close eBPF reader when context is canceled so ReadEvent unblocks.
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		<-ctx.Done()
		_ = d.bpf.Close()
	}()

	var readErr error
	for {
		ev, err := d.bpf.ReadEvent()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				break
			}
			readErr = err
			d.logger.Error("ringbuf read error", "err", err)
			break
		}
		select {
		case events <- ev:
		case <-ctx.Done():
			break
		}
	}

	close(events)
	wg.Wait()
	<-stopDone

	_ = d.bpf.Close()
	if err := d.replay.Close(); err != nil {
		d.logger.Error("close replay store error", "err", err)
	}

	d.logger.Info("gwknopd stopped")
	return readErr
}

// Stats returns current kernel-side eBPF counters.
func (d *Daemon) Stats() (bpfprog.Stats, error) {
	return d.bpf.Stats()
}

func (d *Daemon) handleEvent(ctx context.Context, ev bpfprog.Event) {
	h, err := spa.ParseHeader(ev.Payload)
	if err != nil {
		d.logger.Debug("drop invalid SPA header", "observed_src", ev.SrcIP, "err", err)
		return
	}

	prof, ok := d.profiles[h.ProfileID]
	if !ok {
		d.logger.Debug("drop unknown profile id", "observed_src", ev.SrcIP, "profile_id", h.ProfileID)
		return
	}

	res, err := spa.Decode(ev.Payload, ev.SrcIP, spa.DecodePolicy{
		Key:          prof.cfg.DecodedKey,
		IPMode:       prof.cfg.IPMode,
		DefaultTTL:   prof.cfg.DefaultTTL.Std(),
		MaxTTL:       prof.cfg.MaxTTL.Std(),
		MaxClockSkew: d.cfg.MaxClockSkew.Std(),
	})
	if err != nil {
		d.logger.Warn("reject SPA packet",
			"profile", prof.cfg.Name,
			"observed_src", ev.SrcIP,
			"err", err,
		)
		return
	}

	// Atomically check and persist replay digest BEFORE updating firewall set.
	// Never roll back replay record if backend Add fails; client must retry with a fresh nonce.
	expireAt := res.Packet.Timestamp + int64(d.cfg.MaxClockSkew.Std().Seconds())
	if err := d.replay.CheckAndRecord(res.Packet.ReplayDigest(), expireAt); err != nil {
		d.logger.Warn("reject SPA replay/store",
			"profile", prof.cfg.Name,
			"observed_src", ev.SrcIP,
			"authorized_ip", res.AuthorizedIP,
			"err", err,
		)
		return
	}

	if err := prof.backend.Add(ctx, backend.Entry{
		IP:  res.AuthorizedIP,
		TTL: res.EffectiveTTL,
	}); err != nil {
		d.logger.Error("backend add failed after replay record",
			"profile", prof.cfg.Name,
			"observed_src", ev.SrcIP,
			"authorized_ip", res.AuthorizedIP,
			"ttl", res.EffectiveTTL,
			"err", err,
		)
		return
	}

	d.logger.Info("authorized SPA knock",
		"profile", prof.cfg.Name,
		"msg_type", res.Packet.MsgType,
		"observed_src", ev.SrcIP,
		"authorized_ip", res.AuthorizedIP,
		"ttl", res.EffectiveTTL,
	)
}
