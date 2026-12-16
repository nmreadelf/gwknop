package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kongsys/gwknop/internal/config"
	"github.com/kongsys/gwknop/internal/spa"
	"github.com/kongsys/gwknop/internal/stun"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "keygen":
		runKeygen()
	case "knock":
		runKnock(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `gwknop - Single Packet Authorization client

Usage:
  gwknop knock -server <host:port> -profile <id> -key <base64> [options]
  gwknop keygen
  gwknop help

Commands:
  knock     Send an encrypted SPA knock packet (run "gwknop knock -h" for flags)
  keygen    Generate a random 32-byte base64 symmetric key
  help      Show this help message
`)
}

func runKeygen() {
	key := make([]byte, spa.KeySize)
	if _, err := rand.Read(key); err != nil {
		fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(key))
}

func runKnock(args []string) {
	fs := flag.NewFlagSet("knock", flag.ExitOnError)
	server := fs.String("server", "", "target server host:port (e.g. 203.0.113.1:62201)")
	profileID := fs.Uint("profile", 1, "profile ID")
	keyB64 := fs.String("key", "", "base64-encoded 32-byte symmetric key")
	allowIPStr := fs.String("allow-ip", "", "optional explicit client IP (uses Format 2 75B; omit for Format 1 58B)")
	useSTUN := fs.Bool("stun", false, "discover public IP via STUN and send Format 2 (75B) packet")
	stunServersStr := fs.String("stun-server", strings.Join(stun.DefaultServers, ","), "comma-separated STUN server list (used with -stun)")
	stunTimeout := fs.Duration("stun-timeout", 3*time.Second, "per-STUN-server query timeout")
	ttlStr := fs.String("ttl", "0", "requested TTL (e.g. 30, 30s, 1h30m, 7d; 0 = server default_ttl)")
	_ = fs.Parse(args)

	if *server == "" || *keyB64 == "" {
		fs.Usage()
		os.Exit(2)
	}
	if *allowIPStr != "" && *useSTUN {
		fmt.Fprintln(os.Stderr, "cannot specify both -allow-ip and -stun")
		os.Exit(2)
	}

	ttlSec, err := parseCLITTL(*ttlStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -ttl %q: %v\n", *ttlStr, err)
		os.Exit(2)
	}

	key, err := base64.StdEncoding.DecodeString(*keyB64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid base64 key: %v\n", err)
		os.Exit(1)
	}

	var allowIP netip.Addr
	if *useSTUN {
		stunNet := "udp"
		if raddr, err := net.ResolveUDPAddr("udp", *server); err == nil && raddr.IP != nil {
			if raddr.IP.To4() != nil {
				stunNet = "udp4"
			} else {
				stunNet = "udp6"
			}
		}
		servers := strings.Split(*stunServersStr, ",")
		discovered, err := stun.DiscoverPublicIP(context.Background(), servers, stunNet, *stunTimeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "STUN public IP discovery failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "STUN discovered public IP: %s\n", discovered)
		allowIP = discovered
	} else if *allowIPStr != "" {
		ip, err := netip.ParseAddr(*allowIPStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid -allow-ip: %v\n", err)
			os.Exit(1)
		}
		allowIP = ip
	}

	pkt, err := spa.Encode(spa.EncodeOptions{
		ProfileID: uint32(*profileID),
		Key:       key,
		Timestamp: time.Now().Unix(),
		TTL:       ttlSec,
		AllowIP:   allowIP,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode SPA packet failed: %v\n", err)
		os.Exit(1)
	}

	dialer := net.Dialer{
		Timeout: 5 * time.Second,
		Control: setDontFragment,
	}
	conn, err := dialer.Dial("udp", *server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial %s failed: %v\n", *server, err)
		os.Exit(1)
	}
	defer conn.Close()

	if _, err := conn.Write(pkt); err != nil {
		fmt.Fprintf(os.Stderr, "send SPA packet failed: %v\n", err)
		os.Exit(1)
	}
}

func parseCLITTL(raw string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return 0, nil
	}
	// Backwards-compatible bare integer seconds (e.g. "-ttl 30").
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint32(n), nil
	}
	d, err := config.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, fmt.Errorf("TTL must not be negative")
	}
	sec := math.Ceil(d.Seconds())
	if sec > math.MaxUint32 {
		return 0, fmt.Errorf("TTL exceeds uint32 seconds")
	}
	return uint32(sec), nil
}

func setDontFragment(network, _ string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		switch network {
		case "udp4":
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		case "udp6":
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}
