//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/kongsys/gwknop/internal/backend"
	"github.com/kongsys/gwknop/internal/bpfprog"
	"github.com/kongsys/gwknop/internal/spa"
)

const (
	srvIPv4   = "10.200.1.1"
	cliIPv4   = "10.200.1.2"
	srvIPv6   = "fd00:200::1"
	cliIPv6   = "fd00:200::2"
	knockPort = 62201
	echoPort  = 2222
)

type testEnv struct {
	t           *testing.T
	backendType string
	origNS      netns.NsHandle
	srvNS       netns.NsHandle
	cliNS       netns.NsHandle
	binPath     string
	tmpDir      string
	keyBytes    []byte
	keyB64      string
	echoLn      net.Listener
}

var allBackends = []string{"nftables", "ipset"}

func setupEnv(t *testing.T, backendType string) *testEnv {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("integration tests require root privileges")
	}

	tmpDir := t.TempDir()
	binPath := os.Getenv("GWKNOPD_BIN")
	if binPath == "" {
		// Prefer pre-built binary in repo bin/gwknopd so sudo test runs do not require go on root's PATH.
		for _, candidate := range []string{"./bin/gwknopd", "../../bin/gwknopd"} {
			if abs, err := filepath.Abs(candidate); err == nil {
				if st, err := os.Stat(abs); err == nil && !st.IsDir() {
					binPath = abs
					break
				}
			}
		}
	}
	if binPath == "" {
		binPath = filepath.Join(tmpDir, "gwknopd")
		buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/gwknopd")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build gwknopd: %v\n%s", err, out)
		}
	}

	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("get orig netns: %v", err)
	}

	srvNS, err := netns.New()
	if err != nil {
		_ = origNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("create srv netns: %v", err)
	}
	cliNS, err := netns.New()
	if err != nil {
		_ = srvNS.Close()
		_ = origNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("create cli netns: %v", err)
	}

	// Restore origNS before creating veth pair and moving ends.
	if err := netns.Set(origNS); err != nil {
		t.Fatalf("restore orig netns: %v", err)
	}
	runtime.UnlockOSThread()

	key := make([]byte, spa.KeySize)
	for i := range key {
		key[i] = byte(0x10 + i)
	}

	env := &testEnv{
		t:           t,
		backendType: backendType,
		origNS:      origNS,
		srvNS:       srvNS,
		cliNS:       cliNS,
		binPath:     binPath,
		tmpDir:      tmpDir,
		keyBytes:    key,
		keyB64:      base64.StdEncoding.EncodeToString(key),
	}

	t.Cleanup(func() {
		if env.echoLn != nil {
			_ = env.echoLn.Close()
		}
		_ = env.cliNS.Close()
		_ = env.srvNS.Close()
		_ = env.origNS.Close()
	})

	// Create veth pair inside srvNS, then move peer to cliNS.
	var setupSkip string
	var setupErr error
	env.inNS(env.srvNS, func() {
		veth := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "veth-srv"},
			PeerName:  "veth-cli",
		}
		if err := netlink.LinkAdd(veth); err != nil {
			t.Fatalf("add veth: %v", err)
		}
		peer, err := netlink.LinkByName("veth-cli")
		if err != nil {
			t.Fatalf("lookup veth-cli: %v", err)
		}
		if err := netlink.LinkSetNsFd(peer, int(env.cliNS)); err != nil {
			t.Fatalf("move veth-cli to cliNS: %v", err)
		}

		srvLink, err := netlink.LinkByName("veth-srv")
		if err != nil {
			t.Fatalf("lookup veth-srv: %v", err)
		}
		addAddr(t, srvLink, srvIPv4+"/24")
		addAddr(t, srvLink, srvIPv6+"/64")
		if err := netlink.LinkSetUp(srvLink); err != nil {
			t.Fatalf("up veth-srv: %v", err)
		}
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}

		var fwSkip string
		var fwErr error
		switch backendType {
		case "nftables":
			setupDualStackNFT(t)
		case "ipset":
			fwSkip, fwErr = setupDualStackIPTables()
		default:
			fwErr = fmt.Errorf("unknown backendType %q", backendType)
		}
		if fwSkip != "" || fwErr != nil {
			env.echoLn = nil
			setupSkip = fwSkip
			setupErr = fwErr
			return
		}
		env.echoLn = startEchoServer(t)
	})
	if setupSkip != "" {
		t.Skip(setupSkip)
	}
	if setupErr != nil {
		t.Fatalf("setup firewall (%s): %v", backendType, setupErr)
	}

	env.inNS(env.cliNS, func() {
		cliLink, err := netlink.LinkByName("veth-cli")
		if err != nil {
			t.Fatalf("lookup veth-cli in cliNS: %v", err)
		}
		addAddr(t, cliLink, cliIPv4+"/24")
		addAddr(t, cliLink, cliIPv6+"/64")
		if err := netlink.LinkSetUp(cliLink); err != nil {
			t.Fatalf("up veth-cli: %v", err)
		}
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
	})

	// Wait briefly for IPv6 DAD to settle.
	time.Sleep(150 * time.Millisecond)
	return env
}

func (e *testEnv) inNS(ns netns.NsHandle, fn func()) {
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		if err := netns.Set(ns); err != nil {
			e.t.Errorf("set netns: %v", err)
			return
		}
		defer func() {
			_ = netns.Set(e.origNS)
		}()
		fn()
	}()
	<-done
}

func (e *testEnv) writeConfig(name string, defaultTTL time.Duration, forceClsact bool, iface string, walPath string) string {
	var backendYAML string
	switch e.backendType {
	case "nftables":
		backendYAML = `      type: nftables
      table: inet/filter
      set_v4: gwknop_allow_v4
      set_v6: gwknop_allow_v6`
	case "ipset":
		backendYAML = `      type: ipset
      set_v4: gwknop_allow_v4
      set_v6: gwknop_allow_v6`
	default:
		e.t.Fatalf("unknown backendType %q", e.backendType)
	}

	cfg := fmt.Sprintf(`
interface: %s
knock_port: %d
src_rate_limit_pps: 50
global_rate_limit_pps: 500
max_clock_skew: 60s
force_clsact: %v
replay_store:
  path: %s
  max_entries: 1000
profiles:
  - name: test-profile
    id: 1
    key: %q
    default_ttl: %s
    max_ttl: 60s
    ip_mode: both
    backend:
%s
`, iface, knockPort, forceClsact, walPath, e.keyB64, defaultTTL, backendYAML)
	p := filepath.Join(e.tmpDir, name)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		e.t.Fatalf("write config: %v", err)
	}
	return p
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (e *testEnv) startDaemon(cfgPath string) (*exec.Cmd, *syncBuffer) {
	logs := &syncBuffer{}
	var cmd *exec.Cmd
	e.inNS(e.srvNS, func() {
		cmd = exec.Command(e.binPath, "-config", cfgPath, "-debug")
		cmd.Stdout = logs
		cmd.Stderr = logs
		if err := cmd.Start(); err != nil {
			e.t.Fatalf("start gwknopd: %v", err)
		}
	})
	// Wait until daemon is ready.
	time.Sleep(250 * time.Millisecond)
	return cmd, logs
}

func (e *testEnv) sendUDP(target string, payload []byte) error {
	var sendErr error
	e.inNS(e.cliNS, func() {
		conn, err := net.DialTimeout("udp", target, time.Second)
		if err != nil {
			sendErr = err
			return
		}
		defer conn.Close()
		_, sendErr = conn.Write(payload)
	})
	return sendErr
}

func (e *testEnv) dialEcho(target string, timeout time.Duration) (net.Conn, error) {
	var conn net.Conn
	var dialErr error
	e.inNS(e.cliNS, func() {
		conn, dialErr = net.DialTimeout("tcp", target, timeout)
	})
	return conn, dialErr
}

func assertDialTimeout(t *testing.T, env *testEnv, target string, timeout time.Duration, contextMsg string) {
	t.Helper()
	c, err := env.dialEcho(target, timeout)
	if err == nil {
		_ = c.Close()
		t.Fatalf("%s: expected stealth timeout, but connection succeeded", contextMsg)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("%s: expected stealth timeout (silent DROP), got non-timeout error (e.g. RST): %v", contextMsg, err)
	}
}

func assertKnockPortStealth(t *testing.T, env *testEnv, target string) {
	t.Helper()
	var readErr error
	env.inNS(env.cliNS, func() {
		conn, err := net.DialTimeout("udp", target, time.Second)
		if err != nil {
			readErr = fmt.Errorf("dial udp %s: %w", target, err)
			return
		}
		defer conn.Close()

		// Send an invalid-length UDP packet to knock_port; eBPF must TC_ACT_SHOT it
		// so the kernel never replies with ICMP Port Unreachable (which surfaces as ECONNREFUSED).
		if _, err := conn.Write([]byte("invalid-len-probe")); err != nil {
			readErr = fmt.Errorf("write udp probe: %w", err)
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		buf := make([]byte, 64)
		_, readErr = conn.Read(buf)
	})
	var ne net.Error
	if !errors.As(readErr, &ne) || !ne.Timeout() {
		t.Fatalf("knock port %s was not stealthy (expected read timeout, got ICMP/error): %v", target, readErr)
	}
}

func assertEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	msg := []byte("hello-gwknop")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("echo write failed: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo read failed: %v", err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("echo mismatch: got %q", buf)
	}
}

func TestIntegrationStealthAndDualStackKnock(t *testing.T) {
	for _, be := range allBackends {
		t.Run(be, func(t *testing.T) {
			runStealthAndDualStackKnock(t, be)
		})
	}
}

func runStealthAndDualStackKnock(t *testing.T, backendType string) {
	env := setupEnv(t, backendType)
	walPath := filepath.Join(env.tmpDir, "replay1.wal")
	cfgPath := env.writeConfig("cfg1.yaml", 10*time.Second, false, "veth-srv", walPath)
	cmd, logs := env.startDaemon(cfgPath)
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()

	// 1. Before knock: both IPv4 and IPv6 TCP echo port must time out (stealth DROP, not RST).
	assertDialTimeout(t, env, fmt.Sprintf("%s:%d", srvIPv4, echoPort), 300*time.Millisecond, "IPv4 before knock")
	assertDialTimeout(t, env, fmt.Sprintf("[%s]:%d", srvIPv6, echoPort), 300*time.Millisecond, "IPv6 before knock")

	// 1b. Knock port itself (UDP 62201) must be stealthy (no ICMP Port Unreachable on v4 or v6).
	assertKnockPortStealth(t, env, fmt.Sprintf("%s:%d", srvIPv4, knockPort))
	assertKnockPortStealth(t, env, fmt.Sprintf("[%s]:%d", srvIPv6, knockPort))

	// 2. Format 1 (58B, observed src IP) over IPv4 -> unlocks IPv4.
	pktV4, err := spa.Encode(spa.EncodeOptions{
		ProfileID: 1, Key: env.keyBytes, Timestamp: time.Now().Unix(), TTL: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.sendUDP(fmt.Sprintf("%s:%d", srvIPv4, knockPort), pktV4); err != nil {
		t.Fatalf("send IPv4 knock: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	c4, err := env.dialEcho(fmt.Sprintf("%s:%d", srvIPv4, echoPort), time.Second)
	if err != nil {
		t.Fatalf("IPv4 TCP failed after knock: %v\nlogs:\n%s", err, logs.String())
	}
	assertEcho(t, c4)
	_ = c4.Close()

	// 3. Format 2 (75B, explicit IPv6) sent over IPv4 -> unlocks IPv6!
	pktV6Exp, err := spa.Encode(spa.EncodeOptions{
		ProfileID: 1, Key: env.keyBytes, Timestamp: time.Now().Unix(), TTL: 10,
		AllowIP: netip.MustParseAddr(cliIPv6),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.sendUDP(fmt.Sprintf("%s:%d", srvIPv4, knockPort), pktV6Exp); err != nil {
		t.Fatalf("send explicit IPv6 knock: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	c6, err := env.dialEcho(fmt.Sprintf("[%s]:%d", srvIPv6, echoPort), time.Second)
	if err != nil {
		t.Fatalf("IPv6 TCP failed after explicit knock: %v\nlogs:\n%s", err, logs.String())
	}
	assertEcho(t, c6)
	_ = c6.Close()
}

func TestIntegrationLongConnAndTTLRenewal(t *testing.T) {
	for _, be := range allBackends {
		t.Run(be, func(t *testing.T) {
			runLongConnAndTTLRenewal(t, be)
		})
	}
}

func runLongConnAndTTLRenewal(t *testing.T, backendType string) {
	env := setupEnv(t, backendType)
	walPath := filepath.Join(env.tmpDir, "replay2.wal")
	cfgPath := env.writeConfig("cfg2.yaml", 2*time.Second, false, "veth-srv", walPath)
	cmd, logs := env.startDaemon(cfgPath)
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()

	sendKnock := func() {
		pkt, err := spa.Encode(spa.EncodeOptions{
			ProfileID: 1, Key: env.keyBytes, Timestamp: time.Now().Unix(), TTL: 2,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.sendUDP(fmt.Sprintf("%s:%d", srvIPv4, knockPort), pkt); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
	}

	// Knock and open a persistent TCP connection.
	sendKnock()
	longConn, err := env.dialEcho(fmt.Sprintf("%s:%d", srvIPv4, echoPort), time.Second)
	if err != nil {
		t.Fatalf("dial longConn failed: %v\nlogs:\n%s", err, logs.String())
	}
	defer longConn.Close()
	assertEcho(t, longConn)

	// Wait past 2s TTL: existing conn must stay alive, new conn must time out (stealth DROP).
	time.Sleep(2400 * time.Millisecond)
	assertEcho(t, longConn)
	assertDialTimeout(t, env, fmt.Sprintf("%s:%d", srvIPv4, echoPort), 300*time.Millisecond, "new TCP conn after TTL expiry")

	// Test atomic TTL renewal: knock at t=0, renew at t=1.2s, verify still open at t=2.5s.
	sendKnock()
	time.Sleep(1200 * time.Millisecond)
	sendKnock()
	time.Sleep(1300 * time.Millisecond)
	cRenew, err := env.dialEcho(fmt.Sprintf("%s:%d", srvIPv4, echoPort), time.Second)
	if err != nil {
		t.Fatalf("expected renewed TTL to allow new TCP conn: %v\nlogs:\n%s", err, logs.String())
	}
	assertEcho(t, cRenew)
	_ = cRenew.Close()
}

func TestIntegrationReplayAcrossRestart(t *testing.T) {
	env := setupEnv(t, "nftables")
	walPath := filepath.Join(env.tmpDir, "replay3.wal")
	cfgPath := env.writeConfig("cfg3.yaml", 2*time.Second, false, "veth-srv", walPath)
	cmd, _ := env.startDaemon(cfgPath)

	// Construct one valid packet and blast it concurrently.
	pkt, err := spa.Encode(spa.EncodeOptions{
		ProfileID: 1, Key: env.keyBytes, Timestamp: time.Now().Unix(), TTL: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = env.sendUDP(fmt.Sprintf("%s:%d", srvIPv4, knockPort), pkt)
		}()
	}
	wg.Wait()
	time.Sleep(200 * time.Millisecond)

	// Verify initial knock succeeded.
	c, err := env.dialEcho(fmt.Sprintf("%s:%d", srvIPv4, echoPort), time.Second)
	if err != nil {
		t.Fatalf("initial knock should have succeeded: %v", err)
	}
	_ = c.Close()

	// Graceful stop, wait for 2s nftables TTL to expire, then restart daemon with same WAL.
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	time.Sleep(2300 * time.Millisecond)

	cmd2, logs2 := env.startDaemon(cfgPath)
	defer func() {
		_ = cmd2.Process.Signal(syscall.SIGTERM)
		_ = cmd2.Wait()
	}()

	// Replaying the exact same packet after restart must be rejected (stealth DROP).
	if err := env.sendUDP(fmt.Sprintf("%s:%d", srvIPv4, knockPort), pkt); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	assertDialTimeout(t, env, fmt.Sprintf("%s:%d", srvIPv4, echoPort), 300*time.Millisecond, "replayed packet after restart\nlogs:\n"+logs2.String())
}

func TestIntegrationClsactSigkillRecovery(t *testing.T) {
	env := setupEnv(t, "nftables")
	walPath := filepath.Join(env.tmpDir, "replay4.wal")
	cfgPath := env.writeConfig("cfg4.yaml", 5*time.Second, true, "veth-srv", walPath)

	// Pre-attach a dummy clsact filter to simulate another tool sharing clsact.
	env.inNS(env.srvNS, func() {
		l, err := netlink.LinkByName("veth-srv")
		if err != nil {
			t.Fatal(err)
		}
		q := &netlink.GenericQdisc{
			QdiscAttrs: netlink.QdiscAttrs{
				LinkIndex: l.Attrs().Index,
				Handle:    netlink.MakeHandle(0xffff, 0),
				Parent:    netlink.HANDLE_CLSACT,
			},
			QdiscType: "clsact",
		}
		if err := netlink.QdiscAdd(q); err != nil {
			t.Fatal(err)
		}
		// Place dummy filter at lower priority (0x7777 > 0x6777) because an empty
		// cls_matchall filter returns TC_ACT_OK and would short-circuit lower-priority filters.
		dummy := &netlink.MatchAll{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: l.Attrs().Index,
				Parent:    netlink.HANDLE_MIN_INGRESS,
				Handle:    0x77770001,
				Protocol:  unix.ETH_P_ALL,
				Priority:  0x7777,
			},
		}
		if err := netlink.FilterAdd(dummy); err != nil {
			t.Fatalf("add dummy filter: %v", err)
		}
	})

	// Start daemon in clsact mode, then SIGKILL it.
	cmd1, _ := env.startDaemon(cfgPath)
	_ = cmd1.Process.Signal(syscall.SIGKILL)
	_ = cmd1.Wait()

	// Restart daemon: must replace stale gwknop filter cleanly and preserve dummy filter.
	cmd2, logs2 := env.startDaemon(cfgPath)
	pkt, err := spa.Encode(spa.EncodeOptions{
		ProfileID: 1, Key: env.keyBytes, Timestamp: time.Now().Unix(), TTL: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.sendUDP(fmt.Sprintf("%s:%d", srvIPv4, knockPort), pkt); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	c, err := env.dialEcho(fmt.Sprintf("%s:%d", srvIPv4, echoPort), time.Second)
	if err != nil {
		t.Fatalf("knock failed after SIGKILL recovery: %v\nlogs:\n%s", err, logs2.String())
	}
	_ = c.Close()

	// Graceful stop: gwknop filter must be removed, dummy filter must remain intact.
	_ = cmd2.Process.Signal(syscall.SIGTERM)
	_ = cmd2.Wait()

	env.inNS(env.srvNS, func() {
		l, err := netlink.LinkByName("veth-srv")
		if err != nil {
			t.Fatal(err)
		}
		filters, err := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
		if err != nil {
			t.Fatal(err)
		}
		foundDummy := false
		for _, f := range filters {
			a := f.Attrs()
			if a.Handle == bpfprog.ClsactFilterHandle && a.Priority == bpfprog.ClsactFilterPriority {
				t.Fatalf("gwknop clsact filter was not removed on graceful exit")
			}
			if a.Handle == 0x77770001 && a.Priority == 0x7777 {
				foundDummy = true
			}
		}
		if !foundDummy {
			t.Fatalf("shared clsact dummy filter was unexpectedly removed")
		}
	})
}

func addAddr(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("parse addr %s: %v", cidr, err)
	}
	if addr.IP.To4() == nil {
		// Disable IPv6 DAD in isolated test netns so addresses are immediately usable (non-tentative).
		addr.Flags = unix.IFA_F_NODAD
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("add addr %s: %v", cidr, err)
	}
}

func startEchoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", fmt.Sprintf("[::]:%d", echoPort))
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln
}

func setupDualStackNFT(t *testing.T) {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatalf("nftables.New: %v", err)
	}

	tbl := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   "filter",
	})

	setV4 := &nftables.Set{
		Table:      tbl,
		Name:       "gwknop_allow_v4",
		KeyType:    nftables.TypeIPAddr,
		HasTimeout: true,
	}
	if err := conn.AddSet(setV4, nil); err != nil {
		t.Fatalf("add setV4: %v", err)
	}

	setV6 := &nftables.Set{
		Table:      tbl,
		Name:       "gwknop_allow_v6",
		KeyType:    nftables.TypeIP6Addr,
		HasTimeout: true,
	}
	if err := conn.AddSet(setV6, nil); err != nil {
		t.Fatalf("add setV6: %v", err)
	}

	policyAccept := nftables.ChainPolicyAccept
	ch := conn.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policyAccept,
	})

	// 1. ct state established,related accept
	conn.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: ch,
		Exprs: []expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				Xor:            binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     []byte{0, 0, 0, 0},
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// 2. tcp dport 2222 ip saddr @gwknop_allow_v4 accept
	conn.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: ch,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(echoPort)},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
			&expr.Lookup{SourceRegister: 1, SetName: setV4.Name, SetID: setV4.ID},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// 3. tcp dport 2222 ip6 saddr @gwknop_allow_v6 accept
	conn.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: ch,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(echoPort)},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
			&expr.Lookup{SourceRegister: 1, SetName: setV6.Name, SetID: setV6.ID},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// 4. tcp dport 2222 drop
	conn.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: ch,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(echoPort)},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	if err := conn.Flush(); err != nil {
		t.Fatalf("nftables flush: %v", err)
	}
}

func setupDualStackIPTables() (skipReason string, err error) {
	ipt4, err := exec.LookPath("iptables")
	if err != nil {
		return "iptables binary not found in PATH", nil
	}
	ipt6, err := exec.LookPath("ip6tables")
	if err != nil {
		return "ip6tables binary not found in PATH", nil
	}

	defaultTimeout := uint32(30)
	if err := netlink.IpsetCreate("gwknop_allow_v4", "hash:ip", netlink.IpsetCreateOptions{
		Family:  unix.AF_INET,
		Timeout: &defaultTimeout,
	}); err != nil {
		return fmt.Sprintf("ipset create v4 unsupported in kernel: %v", err), nil
	}
	if err := netlink.IpsetCreate("gwknop_allow_v6", "hash:ip", netlink.IpsetCreateOptions{
		Family:  unix.AF_INET6,
		Timeout: &defaultTimeout,
	}); err != nil {
		return fmt.Sprintf("ipset create v6 unsupported in kernel: %v", err), nil
	}

	portStr := strconv.Itoa(echoPort)
	cmds := [][]string{
		{ipt4, "-N", "SSH_GUARD"},
		{ipt4, "-A", "SSH_GUARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{ipt4, "-A", "SSH_GUARD", "-m", "set", "--match-set", "gwknop_allow_v4", "src", "-j", "ACCEPT"},
		{ipt4, "-A", "SSH_GUARD", "-j", "DROP"},
		{ipt4, "-A", "INPUT", "-p", "tcp", "--dport", portStr, "-j", "SSH_GUARD"},

		{ipt6, "-N", "SSH_GUARD"},
		{ipt6, "-A", "SSH_GUARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{ipt6, "-A", "SSH_GUARD", "-m", "set", "--match-set", "gwknop_allow_v6", "src", "-j", "ACCEPT"},
		{ipt6, "-A", "SSH_GUARD", "-j", "DROP"},
		{ipt6, "-A", "INPUT", "-p", "tcp", "--dport", portStr, "-j", "SSH_GUARD"},
	}
	for _, args := range cmds {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("run %v: %w\n%s", args, err, string(out))
		}
	}
	return "", nil
}

func TestIntegrationIPSetValidateErrors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("integration tests require root privileges")
	}

	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("get orig netns: %v", err)
	}
	testNS, err := netns.New()
	if err != nil {
		_ = origNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("create test netns: %v", err)
	}
	defer func() {
		_ = netns.Set(origNS)
		_ = testNS.Close()
		_ = origNS.Close()
		runtime.UnlockOSThread()
	}()

	// Probe whether kernel ip_set is available.
	to := uint32(30)
	if err := netlink.IpsetCreate("probe_ok_v4", "hash:ip", netlink.IpsetCreateOptions{
		Family:  unix.AF_INET,
		Timeout: &to,
	}); err != nil {
		t.Skipf("ipset unsupported in kernel: %v", err)
	}

	// 1. Missing set -> ErrSetNotFound
	bMissing, _ := backend.NewIPSetBackend(backend.IPSetConfig{SetV4: "does_not_exist"})
	if err := bMissing.Validate(context.Background()); !errors.Is(err, backend.ErrSetNotFound) {
		t.Fatalf("expected ErrSetNotFound, got %v", err)
	}

	// 2. Set without timeout flag -> ErrNoTimeoutFlag
	if err := netlink.IpsetCreate("no_timeout_v4", "hash:ip", netlink.IpsetCreateOptions{
		Family: unix.AF_INET,
	}); err != nil {
		t.Fatalf("create no_timeout_v4: %v", err)
	}
	bNoTO, _ := backend.NewIPSetBackend(backend.IPSetConfig{SetV4: "no_timeout_v4"})
	if err := bNoTO.Validate(context.Background()); !errors.Is(err, backend.ErrNoTimeoutFlag) {
		t.Fatalf("expected ErrNoTimeoutFlag, got %v", err)
	}

	// 3. Wrong type (hash:net instead of hash:ip) -> ErrWrongKeyType
	if err := netlink.IpsetCreate("wrong_type_v4", "hash:net", netlink.IpsetCreateOptions{
		Family:  unix.AF_INET,
		Timeout: &to,
	}); err != nil {
		t.Fatalf("create wrong_type_v4: %v", err)
	}
	bWrongType, _ := backend.NewIPSetBackend(backend.IPSetConfig{SetV4: "wrong_type_v4"})
	if err := bWrongType.Validate(context.Background()); !errors.Is(err, backend.ErrWrongKeyType) {
		t.Fatalf("expected ErrWrongKeyType for hash:net, got %v", err)
	}

	// 4. Wrong family (IPv6 set configured as set_v4) -> ErrWrongKeyType
	if err := netlink.IpsetCreate("wrong_fam_v6", "hash:ip", netlink.IpsetCreateOptions{
		Family:  unix.AF_INET6,
		Timeout: &to,
	}); err != nil {
		t.Fatalf("create wrong_fam_v6: %v", err)
	}
	bWrongFam, _ := backend.NewIPSetBackend(backend.IPSetConfig{SetV4: "wrong_fam_v6"})
	if err := bWrongFam.Validate(context.Background()); !errors.Is(err, backend.ErrWrongKeyType) {
		t.Fatalf("expected ErrWrongKeyType for family mismatch, got %v", err)
	}
}

func resolveClientBinary(t *testing.T, tmpDir string) string {
	t.Helper()
	if p := os.Getenv("GWKNOP_BIN"); p != "" {
		return p
	}
	for _, candidate := range []string{"./bin/gwknop", "../../bin/gwknop"} {
		if abs, err := filepath.Abs(candidate); err == nil {
			if st, err := os.Stat(abs); err == nil && !st.IsDir() {
				return abs
			}
		}
	}
	outPath := filepath.Join(tmpDir, "gwknop")
	cmd := exec.Command("go", "build", "-o", outPath, "../../cmd/gwknop")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build gwknop client: %v\n%s", err, out)
	}
	return outPath
}

func startMockSTUNv4(t *testing.T, listenAddr string, replyIP netip.Addr) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", listenAddr)
	if err != nil {
		t.Fatalf("listen mock stun on %s: %v", listenAddr, err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		const magicCookie = uint32(0x2112A442)
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			txID := buf[8:20]
			a4 := replyIP.As4()
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], magicCookie)
			for i := 0; i < 4; i++ {
				a4[i] ^= cookie[i]
			}

			// 20B STUN Binding Success Response + 12B XOR-MAPPED-ADDRESS IPv4 attribute
			resp := make([]byte, 32)
			binary.BigEndian.PutUint16(resp[0:2], 0x0101)
			binary.BigEndian.PutUint16(resp[2:4], 12)
			binary.BigEndian.PutUint32(resp[4:8], magicCookie)
			copy(resp[8:20], txID)
			binary.BigEndian.PutUint16(resp[20:22], 0x0020) // XOR-MAPPED-ADDRESS
			binary.BigEndian.PutUint16(resp[22:24], 8)
			resp[25] = 0x01 // IPv4
			binary.BigEndian.PutUint16(resp[26:28], 12345)
			copy(resp[28:32], a4[:])

			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	return pc.LocalAddr().String()
}

func TestIntegrationSTUNClientKnock(t *testing.T) {
	env := setupEnv(t, "nftables")
	clientBin := resolveClientBinary(t, env.tmpDir)
	walPath := filepath.Join(env.tmpDir, "replay_stun.wal")

	// Force explicit_only on daemon to prove gwknop -stun sends Format 2 (75B) with STUN-discovered IP.
	cfgPath := env.writeConfig("cfg_stun.yaml", 10*time.Second, false, "veth-srv", walPath)
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	explicitCfg := strings.Replace(string(rawCfg), "ip_mode: both", "ip_mode: explicit_only", 1)
	if err := os.WriteFile(cfgPath, []byte(explicitCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd, logs := env.startDaemon(cfgPath)
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()

	// Start mock STUN server inside srvNS replying with cliIPv4.
	var stunAddr string
	env.inNS(env.srvNS, func() {
		stunAddr = startMockSTUNv4(t, srvIPv4+":0", netip.MustParseAddr(cliIPv4))
	})

	// Before knock: TCP echo port must time out (stealth DROP).
	assertDialTimeout(t, env, fmt.Sprintf("%s:%d", srvIPv4, echoPort), 300*time.Millisecond, "before STUN knock")

	// Run real gwknop CLI inside cliNS with -stun pointing at our mock STUN server.
	var cliOut []byte
	var cliErr error
	env.inNS(env.cliNS, func() {
		c := exec.Command(
			clientBin, "knock",
			"-server", fmt.Sprintf("%s:%d", srvIPv4, knockPort),
			"-profile", "1",
			"-key", env.keyB64,
			"-stun",
			"-stun-server", stunAddr,
			"-ttl", "10",
		)
		cliOut, cliErr = c.CombinedOutput()
	})
	if cliErr != nil {
		t.Fatalf("gwknop -stun failed: %v\noutput:\n%s", cliErr, string(cliOut))
	}
	if !strings.Contains(string(cliOut), "STUN discovered public IP: "+cliIPv4) {
		t.Fatalf("expected STUN discovery output for %s, got:\n%s", cliIPv4, string(cliOut))
	}

	time.Sleep(150 * time.Millisecond)

	conn, err := env.dialEcho(fmt.Sprintf("%s:%d", srvIPv4, echoPort), time.Second)
	if err != nil {
		t.Fatalf("TCP failed after STUN knock: %v\nclient out:\n%s\ndaemon logs:\n%s", err, string(cliOut), logs.String())
	}
	assertEcho(t, conn)
	_ = conn.Close()
}
