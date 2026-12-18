package clientcfg

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParseAndDefaultsInheritance(t *testing.T) {
	raw := `
defaults:
  profile: 3
  ttl: 5m
  stun: true
  stun_servers:
    - stun.miwifi.com:3478
hosts:
  prod-ssh:
    server: 203.0.113.1:62201
    key: "dGVzdGtleQ=="
  corp-http:
    mode: http
    url: https://knock.example.com/knock?target=prod-ssh
    ttl: 1h
    headers:
      Authorization: "Basic dXNlcjpwYXNz"
      X-Custom: "hello"
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	udpHost, ok := cfg.Host("prod-ssh")
	if !ok {
		t.Fatal("missing prod-ssh")
	}
	if udpHost.Mode != ModeUDP || udpHost.Profile != 3 || udpHost.TTL.Std() != 5*time.Minute {
		t.Fatalf("unexpected udpHost: %+v", udpHost)
	}
	if udpHost.STUN == nil || !*udpHost.STUN || len(udpHost.STUNServers) != 1 {
		t.Fatalf("expected STUN inherited from defaults, got %+v", udpHost)
	}

	httpHost, ok := cfg.Host("corp-http")
	if !ok {
		t.Fatal("missing corp-http")
	}
	if httpHost.Mode != ModeHTTP || httpHost.Method != http.MethodPost || httpHost.TTL.Std() != time.Hour {
		t.Fatalf("unexpected httpHost: %+v", httpHost)
	}
	if httpHost.Headers["Authorization"] != "Basic dXNlcjpwYXNz" || httpHost.Headers["X-Custom"] != "hello" {
		t.Fatalf("unexpected http headers: %+v", httpHost.Headers)
	}
}

func TestSendHTTPKnockHeadersAndQuery(t *testing.T) {
	var gotAuth, gotCustom, gotKey, gotTarget, gotTTL, gotIP string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Custom")
		gotKey = r.Header.Get("X-GWKnop-Key")
		gotTarget = r.URL.Query().Get("target")
		gotTTL = r.URL.Query().Get("ttl")
		gotIP = r.URL.Query().Get("ip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	cfg, err := Parse([]byte(`
hosts:
  myhttp:
    url: ` + ts.URL + `/knock
    target: prod-ssh
    key: "mykeyb64"
    allow_ip: 198.51.100.10
    ttl: 1h
    headers:
      Authorization: "Bearer abc"
      X-Custom: "val1"
`))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	h, _ := cfg.Host("myhttp")

	status, body, err := SendHTTPKnock(context.Background(), h, ts.Client())
	if err != nil {
		t.Fatalf("SendHTTPKnock failed: %v", err)
	}
	if status != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("unexpected status/body: %d %s", status, string(body))
	}
	if gotAuth != "Bearer abc" || gotCustom != "val1" || gotKey != "mykeyb64" {
		t.Fatalf("headers mismatch: auth=%q custom=%q key=%q", gotAuth, gotCustom, gotKey)
	}
	if gotTarget != "prod-ssh" || gotTTL != "3600" || gotIP != "198.51.100.10" {
		t.Fatalf("query mismatch: target=%q ttl=%q ip=%q", gotTarget, gotTTL, gotIP)
	}
}
