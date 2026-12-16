package spa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func testKey() []byte {
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

func testNonce() []byte {
	n := make([]byte, NonceSize)
	for i := range n {
		n[i] = byte(0xa0 + i)
	}
	return n
}

func TestEncodeDecodeObservedSrcIP(t *testing.T) {
	now := time.Unix(1700000000, 0)
	key := testKey()
	nonce := testNonce()

	raw, err := Encode(EncodeOptions{
		ProfileID: 42,
		Key:       key,
		Timestamp: now.Unix(),
		TTL:       45,
		Nonce:     nonce,
	})
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if len(raw) != PacketSizeObserved {
		t.Fatalf("expected packet size %d, got %d", PacketSizeObserved, len(raw))
	}

	// Deterministic test vector check (Version=0x01, MsgType=0x01, ProfileID=42)
	if raw[0] != VersionV1 || raw[1] != MsgTypeObservedSrcIP || binary.BigEndian.Uint32(raw[2:6]) != 42 {
		t.Fatalf("unexpected header bytes: %x", raw[:6])
	}

	srcIP := netip.MustParseAddr("203.0.113.10")
	res, err := Decode(raw, srcIP, DecodePolicy{
		Key:          key,
		IPMode:       IPModeBoth,
		DefaultTTL:   30 * time.Second,
		MaxTTL:       300 * time.Second,
		MaxClockSkew: 60 * time.Second,
		Now:          now,
	})
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if res.AuthorizedIP != srcIP {
		t.Fatalf("expected authorized IP %s, got %s", srcIP, res.AuthorizedIP)
	}
	if res.EffectiveTTL != 45*time.Second {
		t.Fatalf("expected TTL 45s, got %s", res.EffectiveTTL)
	}
	if res.Packet.MsgType != MsgTypeObservedSrcIP {
		t.Fatalf("expected MsgTypeObservedSrcIP, got %d", res.Packet.MsgType)
	}

	// Verify deterministic vector round-trip hex is stable
	raw2, err := Encode(EncodeOptions{
		ProfileID: 42,
		Key:       key,
		Timestamp: now.Unix(),
		TTL:       45,
		Nonce:     nonce,
	})
	if err != nil {
		t.Fatalf("Encode 2 failed: %v", err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Fatalf("deterministic encode mismatch: %s vs %s", hex.EncodeToString(raw), hex.EncodeToString(raw2))
	}
}

func TestEncodeDecodeExplicitIPv4AndIPv6(t *testing.T) {
	now := time.Unix(1700000000, 0)
	key := testKey()

	cases := []struct {
		name    string
		allowIP string
		reqTTL  uint32
		wantTTL time.Duration
	}{
		{"IPv4 default TTL", "198.51.100.7", 0, 30 * time.Second},
		{"IPv6 custom TTL", "2001:db8::42", 120, 120 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := netip.MustParseAddr(tc.allowIP)
			raw, err := Encode(EncodeOptions{
				ProfileID: 7,
				Key:       key,
				Timestamp: now.Unix(),
				TTL:       tc.reqTTL,
				AllowIP:   ip,
			})
			if err != nil {
				t.Fatalf("Encode failed: %v", err)
			}
			if len(raw) != PacketSizeExplicit {
				t.Fatalf("expected size %d, got %d", PacketSizeExplicit, len(raw))
			}

			// Observed src IP is intentionally different to verify explicit IP is used.
			observed := netip.MustParseAddr("192.0.2.99")
			res, err := Decode(raw, observed, DecodePolicy{
				Key:          key,
				IPMode:       IPModeExplicitOnly,
				DefaultTTL:   30 * time.Second,
				MaxTTL:       300 * time.Second,
				MaxClockSkew: 60 * time.Second,
				Now:          now,
			})
			if err != nil {
				t.Fatalf("Decode failed: %v", err)
			}
			if res.AuthorizedIP != ip {
				t.Fatalf("expected authorized IP %s, got %s", ip, res.AuthorizedIP)
			}
			if res.EffectiveTTL != tc.wantTTL {
				t.Fatalf("expected TTL %s, got %s", tc.wantTTL, res.EffectiveTTL)
			}
		})
	}
}

func TestProtocolValidationErrors(t *testing.T) {
	now := time.Unix(1700000000, 0)
	key := testKey()
	srcIP := netip.MustParseAddr("203.0.113.10")
	basePolicy := DecodePolicy{
		Key:          key,
		IPMode:       IPModeBoth,
		DefaultTTL:   30 * time.Second,
		MaxTTL:       300 * time.Second,
		MaxClockSkew: 60 * time.Second,
		Now:          now,
	}

	validObs, err := Encode(EncodeOptions{
		ProfileID: 1, Key: key, Timestamp: now.Unix(), TTL: 30, Nonce: testNonce(),
	})
	if err != nil {
		t.Fatal(err)
	}
	validExp, err := Encode(EncodeOptions{
		ProfileID: 1, Key: key, Timestamp: now.Unix(), TTL: 30,
		AllowIP: netip.MustParseAddr("198.51.100.5"), Nonce: testNonce(),
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unknown MsgType", func(t *testing.T) {
		bad := append([]byte(nil), validObs...)
		bad[1] = 0x03
		if _, err := Decode(bad, srcIP, basePolicy); !errors.Is(err, ErrUnknownMsgType) {
			t.Fatalf("expected ErrUnknownMsgType, got %v", err)
		}
	})

	t.Run("unsupported Version", func(t *testing.T) {
		bad := append([]byte(nil), validObs...)
		bad[0] = 0x02
		if _, err := Decode(bad, srcIP, basePolicy); !errors.Is(err, ErrUnsupportedVer) {
			t.Fatalf("expected ErrUnsupportedVer, got %v", err)
		}
	})

	t.Run("length and MsgType mismatch", func(t *testing.T) {
		bad := append([]byte(nil), validExp...)
		bad[1] = MsgTypeObservedSrcIP // 75B packet claiming MsgType=0x01
		if _, err := Decode(bad, srcIP, basePolicy); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("expected ErrInvalidLength, got %v", err)
		}
	})

	t.Run("tampered AAD ProfileID", func(t *testing.T) {
		bad := append([]byte(nil), validObs...)
		bad[5] ^= 0xff
		if _, err := Decode(bad, srcIP, basePolicy); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed, got %v", err)
		}
	})

	t.Run("tampered ciphertext", func(t *testing.T) {
		bad := append([]byte(nil), validObs...)
		bad[35] ^= 0x01
		if _, err := Decode(bad, srcIP, basePolicy); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed, got %v", err)
		}
	})

	t.Run("clock skew exceeded", func(t *testing.T) {
		oldPkt, err := Encode(EncodeOptions{
			ProfileID: 1, Key: key, Timestamp: now.Unix() - 61, TTL: 30,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(oldPkt, srcIP, basePolicy); !errors.Is(err, ErrClockSkew) {
			t.Fatalf("expected ErrClockSkew, got %v", err)
		}
	})

	t.Run("TTL exceeds max_ttl rejected", func(t *testing.T) {
		bigTTL, err := Encode(EncodeOptions{
			ProfileID: 1, Key: key, Timestamp: now.Unix(), TTL: 301,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(bigTTL, srcIP, basePolicy); !errors.Is(err, ErrTTLExceeded) {
			t.Fatalf("expected ErrTTLExceeded, got %v", err)
		}
	})

	t.Run("IPMode enforcement", func(t *testing.T) {
		p := basePolicy
		p.IPMode = IPModeExplicitOnly
		if _, err := Decode(validObs, srcIP, p); !errors.Is(err, ErrIPModeDisallowed) {
			t.Fatalf("expected ErrIPModeDisallowed for obs in explicit_only, got %v", err)
		}
		p.IPMode = IPModeObservedOnly
		if _, err := Decode(validExp, srcIP, p); !errors.Is(err, ErrIPModeDisallowed) {
			t.Fatalf("expected ErrIPModeDisallowed for exp in observed_only, got %v", err)
		}
	})

	t.Run("invalid explicit IPs rejected on encode", func(t *testing.T) {
		for _, s := range []string{"0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1", "ff02::1"} {
			_, err := Encode(EncodeOptions{
				ProfileID: 1, Key: key, Timestamp: now.Unix(), TTL: 30,
				AllowIP: netip.MustParseAddr(s),
			})
			if !errors.Is(err, ErrInvalidAllowIP) {
				t.Fatalf("expected ErrInvalidAllowIP for %s, got %v", s, err)
			}
		}
	})

	t.Run("non-zero IPv4 padding rejected on decode (no fallback)", func(t *testing.T) {
		// Manually seal an explicit IPv4 packet with non-zero trailing padding bytes.
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			t.Fatal(err)
		}
		pt := make([]byte, PlaintextSizeExplicit)
		binary.BigEndian.PutUint64(pt[0:8], uint64(now.Unix()))
		binary.BigEndian.PutUint32(pt[8:12], 30)
		pt[12] = FamilyIPv4
		copy(pt[13:17], []byte{198, 51, 100, 5})
		pt[28] = 0x01 // non-zero padding

		nonce := testNonce()
		raw := make([]byte, HeaderSize+NonceSize, PacketSizeExplicit)
		raw[0] = VersionV1
		raw[1] = MsgTypeExplicitIP
		binary.BigEndian.PutUint32(raw[2:6], 1)
		copy(raw[6:30], nonce)
		raw = aead.Seal(raw, nonce, pt, raw[0:HeaderSize])

		if _, err := Decode(raw, srcIP, basePolicy); !errors.Is(err, ErrNonZeroPadding) {
			t.Fatalf("expected ErrNonZeroPadding, got %v", err)
		}
	})
}
