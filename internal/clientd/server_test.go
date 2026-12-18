package clientd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/kongsys/gwknop/internal/spa"
)

func testKey() ([]byte, string) {
	k := make([]byte, spa.KeySize)
	for i := range k {
		k[i] = byte(0x20 + i)
	}
	return k, base64.StdEncoding.EncodeToString(k)
}

func TestClientdAliasXForwardedForAndDefaultTTL(t *testing.T) {
	keyBytes, keyB64 := testKey()
	cfg, err := ParseConfig([]byte(`
listen: 127.0.0.1:8080
trust_proxy_headers: true
trusted_proxies:
  - 127.0.0.1/8
targets:
  prod-ssh:
    addr: 203.0.113.10:62201
    profile: 7
    key: "` + keyB64 + `"
`))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	var sentAddr string
	var sentPkt []byte
	fixedNow := time.Unix(1700000000, 0)

	srv := NewServer(cfg, nil, func(_ context.Context, addr string, payload []byte) error {
		sentAddr = addr
		sentPkt = append([]byte(nil), payload...)
		return nil
	})
	srv.nowFn = func() time.Time { return fixedNow }

	// X-Forwarded-For from trusted proxy + omitted TTL (must default to 300s)
	req := httptest.NewRequest(http.MethodPost, "/knock?target=prod-ssh", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Forwarded-For", "198.51.100.25, 10.0.0.1")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp knockResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal resp: %v", err)
	}
	if !resp.OK || resp.DestAddr != "203.0.113.10:62201" || resp.AuthorizedIP != "198.51.100.25" || resp.TTL != "5m0s" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if sentAddr != "203.0.113.10:62201" {
		t.Fatalf("expected sentAddr 203.0.113.10:62201, got %s", sentAddr)
	}

	// Verify actual SPA packet decodes as Format 2 (75B, explicit IP = 198.51.100.25, TTL = 300s).
	decoded, err := spa.Decode(sentPkt, netip.MustParseAddr("192.0.2.1"), spa.DecodePolicy{
		Key:          keyBytes,
		IPMode:       spa.IPModeExplicitOnly,
		DefaultTTL:   30 * time.Second,
		MaxTTL:       24 * time.Hour,
		MaxClockSkew: 60 * time.Second,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatalf("spa.Decode failed: %v", err)
	}
	if decoded.AuthorizedIP != netip.MustParseAddr("198.51.100.25") || decoded.EffectiveTTL != 300*time.Second {
		t.Fatalf("unexpected decoded packet: ip=%s ttl=%s", decoded.AuthorizedIP, decoded.EffectiveTTL)
	}
}

func TestClientdUntrustedProxyIgnoresXFF(t *testing.T) {
	_, keyB64 := testKey()
	cfg, err := ParseConfig([]byte(`
trust_proxy_headers: true
trusted_proxies:
  - 127.0.0.1/8
targets:
  prod-ssh:
    addr: 203.0.113.10:62201
    profile: 1
    key: "` + keyB64 + `"
`))
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(cfg, nil, func(_ context.Context, _ string, _ []byte) error { return nil })

	// RemoteAddr is NOT in trusted_proxies -> spoofed X-Forwarded-For must be ignored!
	req := httptest.NewRequest(http.MethodGet, "/knock?target=prod-ssh&ttl=1h", nil)
	req.RemoteAddr = "198.51.100.99:40000"
	req.Header.Set("X-Forwarded-For", "203.0.113.200")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp knockResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.AuthorizedIP != "198.51.100.99" || resp.TTL != "1h0m0s" {
		t.Fatalf("expected RemoteAddr 198.51.100.99 and TTL 1h, got %+v", resp)
	}
}

func TestClientdDirectTargetCustomIPAndValidation(t *testing.T) {
	_, keyB64 := testKey()
	cfg, err := ParseConfig([]byte(`
allow_direct_target: true
default_profile: 3
default_key: "` + keyB64 + `"
default_max_ttl: 7d
allow_custom_ip: true
targets:
  locked:
    addr: 203.0.113.10:62201
    allow_custom_ip: false
`))
	if err != nil {
		t.Fatal(err)
	}

	var sentAddr string
	srv := NewServer(cfg, nil, func(_ context.Context, addr string, _ []byte) error {
		sentAddr = addr
		return nil
	})

	// 1. Direct targetAddr with domain:port + explicit ip query param + 7d TTL
	req := httptest.NewRequest(http.MethodPost, "/knock?targetAddr=ssh.example.com:62201&src=2001:db8::5&ttl=7d", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for targetAddr domain:port, got %d: %s", rec.Code, rec.Body.String())
	}
	if sentAddr != "ssh.example.com:62201" {
		t.Fatalf("expected direct dest ssh.example.com:62201, got %s", sentAddr)
	}

	// 1b. Direct targetAddr with ip:port overriding a named target alias
	req = httptest.NewRequest(http.MethodPost, "/knock?target=locked&targetAddr=198.51.100.50:62201", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "198.51.100.25")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for alias + targetAddr override, got %d: %s", rec.Code, rec.Body.String())
	}
	if sentAddr != "198.51.100.50:62201" {
		t.Fatalf("expected overridden dest 198.51.100.50:62201, got %s", sentAddr)
	}

	// 2. TTL > max_ttl -> 400
	req = httptest.NewRequest(http.MethodPost, "/knock?targetAddr=198.51.100.50:62201&ip=2001:db8::5&ttl=8d", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ttl > max_ttl, got %d", rec.Code)
	}

	// 3. Target with allow_custom_ip=false rejects ?ip=... -> 403
	req = httptest.NewRequest(http.MethodPost, "/knock?target=locked&ip=198.51.100.5", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed custom ip, got %d", rec.Code)
	}

	// 4. targetAddr when allow_direct_target=false -> 403
	cfgNoDirect, err := ParseConfig([]byte(`
allow_direct_target: false
targets:
  prod:
    addr: 203.0.113.10:62201
    profile: 1
    key: "` + keyB64 + `"
`))
	if err != nil {
		t.Fatal(err)
	}
	srvNoDirect := NewServer(cfgNoDirect, nil, func(_ context.Context, _ string, _ []byte) error { return nil })
	req = httptest.NewRequest(http.MethodPost, "/knock?targetAddr=ssh.example.com:62201", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	srvNoDirect.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when allow_direct_target=false, got %d", rec.Code)
	}
}

func TestClientdUnixSocketListener(t *testing.T) {
	_, keyB64 := testKey()
	sockPath := filepath.Join(t.TempDir(), "gwknop.sock")
	cfg, err := ParseConfig([]byte(`
listen: unix:` + sockPath + `,0666
targets:
  prod-ssh:
    addr: 203.0.113.10:62201
    profile: 1
    key: "` + keyB64 + `"
`))
	if err != nil {
		t.Fatalf("ParseConfig unix failed: %v", err)
	}
	if cfg.ListenAddr != sockPath || cfg.ListenFileMode != 0o666 {
		t.Fatalf("unexpected unix addr/mode: addr=%q mode=%#o", cfg.ListenAddr, cfg.ListenFileMode)
	}

	ln, cleanup, err := Listen(cfg)
	if err != nil {
		t.Fatalf("Listen unix failed: %v", err)
	}
	defer cleanup()

	srv := NewServer(cfg, nil, func(_ context.Context, _ string, _ []byte) error { return nil })
	httpSrv := &http.Server{Handler: srv.Handler()}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}

	req, err := http.NewRequest(http.MethodPost, "http://unix/knock?target=prod-ssh", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unix socket request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 over unix socket, got %d", resp.StatusCode)
	}
	var kr knockResponse
	if err := json.NewDecoder(resp.Body).Decode(&kr); err != nil {
		t.Fatal(err)
	}
	if kr.AuthorizedIP != "198.51.100.77" || kr.TTL != "5m0s" || !kr.Encrypted {
		t.Fatalf("unexpected unix socket knock response: %+v", kr)
	}
}

func TestClientdTargetAddrKeyOverrideAndMissingKey(t *testing.T) {
	reqKeyBytes, reqKeyB64 := testKey()
	// allow_direct_target=true with NO default_key configured.
	cfg, err := ParseConfig([]byte(`
allow_direct_target: true
default_profile: 1
`))
	if err != nil {
		t.Fatalf("ParseConfig without default_key failed: %v", err)
	}

	var sentCount int
	var sentPkt []byte
	fixedNow := time.Unix(1700000000, 0)
	srv := NewServer(cfg, nil, func(_ context.Context, _ string, payload []byte) error {
		sentCount++
		sentPkt = append([]byte(nil), payload...)
		return nil
	})
	srv.nowFn = func() time.Time { return fixedNow }

	// 1. No key param and empty default_key -> must NOT encrypt/send, return 400 with encrypted=false.
	req := httptest.NewRequest(http.MethodPost, "/knock?targetAddr=ssh.example.com:62201&ip=198.51.100.25", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when no key & empty default_key, got %d: %s", rec.Code, rec.Body.String())
	}
	if sentCount != 0 {
		t.Fatalf("expected 0 packets sent when key is missing, got %d", sentCount)
	}
	var errResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatal(err)
	}
	if errResp["ok"] != false || errResp["encrypted"] != false {
		t.Fatalf("expected ok=false and encrypted=false, got %+v", errResp)
	}

	// 2. Providing key via X-GWKnop-Key header + profile=9 -> succeeds and encrypts with that key.
	req = httptest.NewRequest(http.MethodPost, "/knock?targetAddr=ssh.example.com:62201&ip=198.51.100.25&profile=9", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-GWKnop-Key", reqKeyB64)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with X-GWKnop-Key, got %d: %s", rec.Code, rec.Body.String())
	}
	if sentCount != 1 {
		t.Fatalf("expected 1 packet sent, got %d", sentCount)
	}
	decoded, err := spa.Decode(sentPkt, netip.MustParseAddr("192.0.2.1"), spa.DecodePolicy{
		Key:          reqKeyBytes,
		IPMode:       spa.IPModeExplicitOnly,
		DefaultTTL:   30 * time.Second,
		MaxTTL:       24 * time.Hour,
		MaxClockSkew: 60 * time.Second,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatalf("spa.Decode failed: %v", err)
	}
	if decoded.Packet.ProfileID != 9 || decoded.AuthorizedIP != netip.MustParseAddr("198.51.100.25") {
		t.Fatalf("unexpected decoded packet: %+v", decoded)
	}
}
