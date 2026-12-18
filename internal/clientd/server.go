package clientd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kongsys/gwknop/internal/config"
	"github.com/kongsys/gwknop/internal/spa"
)

// Sender dispatches an encoded SPA packet to a destination UDP address ("host:port").
type Sender func(ctx context.Context, addr string, payload []byte) error

// Server exposes an HTTP API for a frontend reverse proxy to trigger SPA knocks.
type Server struct {
	cfg    *Config
	logger *slog.Logger
	send   Sender
	nowFn  func() time.Time
	mux    *http.ServeMux
}

// NewServer constructs a clientd HTTP handler backed by cfg and send.
func NewServer(cfg *Config, logger *slog.Logger, send Sender) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if send == nil {
		send = defaultUDPSend
	}
	s := &Server{
		cfg:    cfg,
		logger: logger,
		send:   send,
		nowFn:  time.Now,
		mux:    http.NewServeMux(),
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/knock", s.handleKnock)
	return s
}

// Listen creates a TCP or Unix Domain Socket listener according to cfg.
// For Unix sockets, it creates parent directories, removes any stale socket file,
// applies ListenFileMode, and returns a cleanup func to remove the socket on shutdown.
func Listen(cfg *Config) (net.Listener, func(), error) {
	if cfg.ListenNetwork == "unix" {
		dir := filepath.Dir(cfg.ListenAddr)
		_, statErr := os.Stat(dir)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, nil, fmt.Errorf("clientd: create unix socket dir: %w", err)
		}
		// Ensure newly created directory has 0755 (r-x for group/others) regardless of process umask.
		if os.IsNotExist(statErr) {
			_ = os.Chmod(dir, 0o755)
		}
		if fi, err := os.Lstat(cfg.ListenAddr); err == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				return nil, nil, fmt.Errorf("clientd: listen path %q exists and is not a unix socket", cfg.ListenAddr)
			}
			if err := os.Remove(cfg.ListenAddr); err != nil {
				return nil, nil, fmt.Errorf("clientd: remove stale unix socket %q: %w", cfg.ListenAddr, err)
			}
		}
		ln, err := net.Listen("unix", cfg.ListenAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("clientd: listen unix %q: %w", cfg.ListenAddr, err)
		}
		if cfg.ListenFileMode != 0 {
			if err := os.Chmod(cfg.ListenAddr, cfg.ListenFileMode); err != nil {
				_ = ln.Close()
				_ = os.Remove(cfg.ListenAddr)
				return nil, nil, fmt.Errorf("clientd: chmod unix socket %q: %w", cfg.ListenAddr, err)
			}
		}
		cleanup := func() {
			_ = os.Remove(cfg.ListenAddr)
		}
		return ln, cleanup, nil
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("clientd: listen tcp %q: %w", cfg.ListenAddr, err)
	}
	return ln, func() {}, nil
}

// Handler returns the http.Handler for serving requests.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type knockResponse struct {
	OK           bool   `json:"ok"`
	Encrypted    bool   `json:"encrypted"`
	Target       string `json:"target"`
	DestAddr     string `json:"dest_addr"`
	AuthorizedIP string `json:"authorized_ip"`
	TTL          string `json:"ttl"`
}

func (s *Server) handleKnock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed (use GET or POST)")
		return
	}

	q := r.URL.Query()

	// 1. Resolve destination server alias and/or explicit targetAddr (ip:port or domain:port).
	targetParam := firstNonEmpty(q.Get("target"), q.Get("server"), q.Get("dest"))
	targetAddrParam := firstNonEmpty(q.Get("targetAddr"), q.Get("target_addr"))
	if targetParam == "" && targetAddrParam == "" {
		writeError(w, http.StatusBadRequest, "missing required query parameter: target (or targetAddr/server/dest)")
		return
	}
	targetCfg, targetLabel, err := s.resolveTarget(targetParam, targetAddrParam)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errTargetNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, errDirectTargetDisallowed) {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}

	// 1b. Optional per-request profile & key override (especially for targetAddr).
	if profParam := strings.TrimSpace(q.Get("profile")); profParam != "" {
		p, err := strconv.ParseUint(profParam, 10, 32)
		if err != nil || p == 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid profile %q (must be positive uint32)", profParam))
			return
		}
		targetCfg.Profile = uint32(p)
	}
	if keyParam := firstNonEmpty(q.Get("key"), r.Header.Get("X-GWKnop-Key")); keyParam != "" {
		kb, err := decodeKey(keyParam)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid key parameter: %v", err))
			return
		}
		targetCfg.DecodedKey = kb
	}
	if len(targetCfg.DecodedKey) != spa.KeySize {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":        false,
			"encrypted": false,
			"error":     "no key specified and default_key is empty; packet not encrypted or sent",
		})
		return
	}

	// 2. Resolve authorized source IP: query param (ip/src) or HTTP client IP (with trusted X-Forwarded-For).
	ipParam := firstNonEmpty(q.Get("ip"), q.Get("src"))
	authIP, ipSource, err := s.resolveClientIP(r, ipParam, targetCfg)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errCustomIPDisallowed) {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}

	// 3. Resolve TTL (default 300s / target default_ttl if omitted).
	ttlParam := strings.TrimSpace(q.Get("ttl"))
	ttlDur, ttlSec, err := resolveTTL(ttlParam, targetCfg)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// 4. Encode Format 2 (75B, AEAD-authenticated explicit IP) SPA packet and send via UDP.
	pkt, err := spa.Encode(spa.EncodeOptions{
		ProfileID: targetCfg.Profile,
		Key:       targetCfg.DecodedKey,
		Timestamp: s.nowFn().Unix(),
		TTL:       ttlSec,
		AllowIP:   authIP,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("encode SPA packet failed: %v", err))
		return
	}

	if err := s.send(r.Context(), targetCfg.Addr, pkt); err != nil {
		s.logger.Error("send SPA packet failed",
			"target", targetLabel,
			"dest_addr", targetCfg.Addr,
			"authorized_ip", authIP,
			"err", err,
		)
		writeError(w, http.StatusBadGateway, fmt.Sprintf("send SPA packet failed: %v", err))
		return
	}

	s.logger.Info("sent SPA knock via client daemon",
		"target", targetLabel,
		"dest_addr", targetCfg.Addr,
		"profile", targetCfg.Profile,
		"authorized_ip", authIP,
		"ip_source", ipSource,
		"ttl", ttlDur,
	)

	writeJSON(w, http.StatusOK, knockResponse{
		OK:           true,
		Encrypted:    true,
		Target:       targetLabel,
		DestAddr:     targetCfg.Addr,
		AuthorizedIP: authIP.String(),
		TTL:          ttlDur.String(),
	})
}

var (
	errTargetNotFound         = errors.New("unknown target alias")
	errDirectTargetDisallowed = errors.New("direct targetAddr is disabled (set allow_direct_target: true to enable)")
	errCustomIPDisallowed     = errors.New("explicit ip/src query parameter is disabled for this target")
)

func (s *Server) resolveTarget(targetParam, targetAddrParam string) (TargetConfig, string, error) {
	// Case A: explicit targetAddr provided alongside a named target alias -> inherit alias key/profile/TTL, override Addr.
	if targetParam != "" && targetAddrParam != "" {
		t, ok := s.cfg.Targets[targetParam]
		if !ok {
			return TargetConfig{}, "", fmt.Errorf("%w: %q", errTargetNotFound, targetParam)
		}
		if !s.cfg.AllowDirectTarget {
			return TargetConfig{}, "", errDirectTargetDisallowed
		}
		if err := validateHostPort(targetAddrParam); err != nil {
			return TargetConfig{}, "", err
		}
		t.Addr = targetAddrParam
		return t, targetParam, nil
	}

	// Case B: only targetAddr provided -> direct target using default_profile & default_key.
	if targetAddrParam != "" {
		if !s.cfg.AllowDirectTarget {
			return TargetConfig{}, "", errDirectTargetDisallowed
		}
		if err := validateHostPort(targetAddrParam); err != nil {
			return TargetConfig{}, "", err
		}
		return TargetConfig{
			Addr:       targetAddrParam,
			Profile:    s.cfg.DefaultProfile,
			DecodedKey: s.cfg.DecodedDefaultKey,
			DefaultTTL: s.cfg.DefaultTTL,
			MaxTTL:     s.cfg.DefaultMaxTTL,
		}, targetAddrParam, nil
	}

	// Case C: targetParam matches a configured alias.
	if t, ok := s.cfg.Targets[targetParam]; ok {
		return t, targetParam, nil
	}

	// Case D: targetParam itself is a direct host:port (when allow_direct_target is enabled).
	if !s.cfg.AllowDirectTarget {
		return TargetConfig{}, "", fmt.Errorf("%w: %q", errTargetNotFound, targetParam)
	}
	if err := validateHostPort(targetParam); err != nil {
		return TargetConfig{}, "", err
	}
	return TargetConfig{
		Addr:       targetParam,
		Profile:    s.cfg.DefaultProfile,
		DecodedKey: s.cfg.DecodedDefaultKey,
		DefaultTTL: s.cfg.DefaultTTL,
		MaxTTL:     s.cfg.DefaultMaxTTL,
	}, targetParam, nil
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" || portStr == "" {
		return fmt.Errorf("invalid targetAddr %q (expected ip:port or domain:port)", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port in targetAddr %q", addr)
	}
	return nil
}

func (s *Server) resolveClientIP(r *http.Request, ipParam string, target TargetConfig) (netip.Addr, string, error) {
	if ipParam != "" {
		allowCustom := s.cfg.AllowCustomIP
		if target.AllowCustomIP != nil {
			allowCustom = *target.AllowCustomIP
		}
		if !allowCustom {
			return netip.Addr{}, "", errCustomIPDisallowed
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(ipParam))
		if err != nil {
			return netip.Addr{}, "", fmt.Errorf("invalid ip parameter %q: %w", ipParam, err)
		}
		ip = ip.Unmap()
		if err := validateUsableIP(ip); err != nil {
			return netip.Addr{}, "", err
		}
		return ip, "query", nil
	}

	// Requests arriving over a Unix Domain Socket have RemoteAddr == "@" or "".
	// Access to the socket is controlled by filesystem permissions, so treat as a trusted local proxy.
	isUnixPeer := r.RemoteAddr == "@" || r.RemoteAddr == ""
	var remoteIP netip.Addr
	var remoteErr error
	if !isUnixPeer {
		remoteIP, remoteErr = parseRemoteIP(r.RemoteAddr)
	}

	trusted := isUnixPeer || (remoteErr == nil && s.isTrustedProxy(remoteIP))
	if s.cfg.TrustProxyHeaders && trusted {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if ip, ok := parseXForwardedFor(xff); ok {
				if err := validateUsableIP(ip); err != nil {
					return netip.Addr{}, "", fmt.Errorf("invalid X-Forwarded-For IP %s: %w", ip, err)
				}
				return ip, "x-forwarded-for", nil
			}
			return netip.Addr{}, "", fmt.Errorf("malformed X-Forwarded-For header %q", xff)
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			ip, err := netip.ParseAddr(xri)
			if err != nil {
				return netip.Addr{}, "", fmt.Errorf("malformed X-Real-IP header %q", xri)
			}
			ip = ip.Unmap()
			if err := validateUsableIP(ip); err != nil {
				return netip.Addr{}, "", fmt.Errorf("invalid X-Real-IP %s: %w", ip, err)
			}
			return ip, "x-real-ip", nil
		}
	}

	if isUnixPeer {
		return netip.Addr{}, "", errors.New("unix socket request missing ip/src parameter and X-Forwarded-For/X-Real-IP header")
	}
	if remoteErr != nil {
		return netip.Addr{}, "", fmt.Errorf("cannot determine remote client IP: %w", remoteErr)
	}
	if err := validateUsableIP(remoteIP); err != nil {
		return netip.Addr{}, "", fmt.Errorf("invalid remote IP %s: %w", remoteIP, err)
	}
	return remoteIP, "remote-addr", nil
}

func (s *Server) isTrustedProxy(ip netip.Addr) bool {
	if len(s.cfg.TrustedPrefixes) == 0 {
		return true
	}
	for _, p := range s.cfg.TrustedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func parseRemoteIP(remoteAddr string) (netip.Addr, error) {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}

func parseXForwardedFor(header string) (netip.Addr, bool) {
	parts := strings.Split(header, ",")
	for _, part := range parts {
		cand := strings.TrimSpace(part)
		if cand == "" {
			continue
		}
		if ip, err := netip.ParseAddr(cand); err == nil {
			return ip.Unmap(), true
		}
		return netip.Addr{}, false
	}
	return netip.Addr{}, false
}

func validateUsableIP(ip netip.Addr) error {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return fmt.Errorf("IP %s is not a valid routable client address", ip)
	}
	return nil
}

func resolveTTL(raw string, target TargetConfig) (time.Duration, uint32, error) {
	var d time.Duration
	if raw == "" {
		d = target.DefaultTTL.Std()
	} else if n, err := strconv.ParseUint(raw, 10, 32); err == nil {
		if n == 0 {
			d = target.DefaultTTL.Std()
		} else {
			d = time.Duration(n) * time.Second
		}
	} else {
		parsed, err := config.ParseDuration(raw)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid ttl %q: %w", raw, err)
		}
		if parsed <= 0 {
			return 0, 0, fmt.Errorf("ttl must be positive, got %q", raw)
		}
		d = parsed
	}

	if d > target.MaxTTL.Std() {
		return 0, 0, fmt.Errorf("requested ttl %s exceeds max_ttl %s", d, target.MaxTTL)
	}
	sec := math.Ceil(d.Seconds())
	if sec < 1 {
		sec = 1
	}
	if sec > math.MaxUint32 {
		return 0, 0, fmt.Errorf("ttl %s exceeds uint32 seconds", d)
	}
	return time.Duration(sec) * time.Second, uint32(sec), nil
}

func defaultUDPSend(ctx context.Context, addr string, payload []byte) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(payload)
	return err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
