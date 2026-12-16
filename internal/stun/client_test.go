package stun

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func startMockSTUNServer(t *testing.T, replyIP netip.Addr, useXOR bool, corruptTxID bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock stun: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < stunHeaderSize {
				continue
			}
			var txID [12]byte
			copy(txID[:], buf[8:20])
			if corruptTxID {
				txID[0] ^= 0xff
			}

			var attr []byte
			if replyIP.Is4() {
				attr = make([]byte, 12) // 4B attr hdr + 8B val
				if useXOR {
					binary.BigEndian.PutUint16(attr[0:2], attrXORMappedAddress)
				} else {
					binary.BigEndian.PutUint16(attr[0:2], attrMappedAddress)
				}
				binary.BigEndian.PutUint16(attr[2:4], 8)
				attr[5] = addrFamilyIPv4
				binary.BigEndian.PutUint16(attr[6:8], 12345)
				a4 := replyIP.As4()
				if useXOR {
					var cookie [4]byte
					binary.BigEndian.PutUint32(cookie[:], magicCookie)
					for i := 0; i < 4; i++ {
						a4[i] ^= cookie[i]
					}
				}
				copy(attr[8:12], a4[:])
			} else {
				attr = make([]byte, 24) // 4B attr hdr + 20B val
				if useXOR {
					binary.BigEndian.PutUint16(attr[0:2], attrXORMappedAddress)
				} else {
					binary.BigEndian.PutUint16(attr[0:2], attrMappedAddress)
				}
				binary.BigEndian.PutUint16(attr[2:4], 20)
				attr[5] = addrFamilyIPv6
				binary.BigEndian.PutUint16(attr[6:8], 12345)
				a16 := replyIP.As16()
				if useXOR {
					var mask [16]byte
					binary.BigEndian.PutUint32(mask[0:4], magicCookie)
					copy(mask[4:16], txID[:])
					for i := 0; i < 16; i++ {
						a16[i] ^= mask[i]
					}
				}
				copy(attr[8:24], a16[:])
			}

			resp := make([]byte, stunHeaderSize+len(attr))
			binary.BigEndian.PutUint16(resp[0:2], msgBindingSuccessResponse)
			binary.BigEndian.PutUint16(resp[2:4], uint16(len(attr)))
			binary.BigEndian.PutUint32(resp[4:8], magicCookie)
			copy(resp[8:20], txID[:])
			copy(resp[20:], attr)

			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	return pc.LocalAddr().String()
}

func TestDiscoverPublicIPv4XORMapped(t *testing.T) {
	want := netip.MustParseAddr("198.51.100.42")
	srv := startMockSTUNServer(t, want, true, false)

	got, err := DiscoverPublicIP(context.Background(), []string{srv}, "udp4", time.Second)
	if err != nil {
		t.Fatalf("DiscoverPublicIP failed: %v", err)
	}
	if got != want {
		t.Fatalf("expected %s, got %s", want, got)
	}
}

func TestDiscoverPublicIPv6XORMapped(t *testing.T) {
	want := netip.MustParseAddr("2001:db8::99")
	srv := startMockSTUNServer(t, want, true, false)

	got, err := DiscoverPublicIP(context.Background(), []string{srv}, "udp4", time.Second)
	if err != nil {
		t.Fatalf("DiscoverPublicIP failed: %v", err)
	}
	if got != want {
		t.Fatalf("expected %s, got %s", want, got)
	}
}

func TestDiscoverPublicIPFallbackMappedAddress(t *testing.T) {
	want := netip.MustParseAddr("203.0.113.77")
	srv := startMockSTUNServer(t, want, false, false)

	got, err := DiscoverPublicIP(context.Background(), []string{srv}, "udp4", time.Second)
	if err != nil {
		t.Fatalf("DiscoverPublicIP failed: %v", err)
	}
	if got != want {
		t.Fatalf("expected %s, got %s", want, got)
	}
}

func TestDiscoverPublicIPFailoverAndTxIDMismatch(t *testing.T) {
	want := netip.MustParseAddr("198.51.100.88")
	badSrv := startMockSTUNServer(t, netip.MustParseAddr("192.0.2.1"), true, true)
	goodSrv := startMockSTUNServer(t, want, true, false)

	got, err := DiscoverPublicIP(context.Background(), []string{badSrv, goodSrv}, "udp4", time.Second)
	if err != nil {
		t.Fatalf("expected failover to good STUN server, got error: %v", err)
	}
	if got != want {
		t.Fatalf("expected %s, got %s", want, got)
	}
}
