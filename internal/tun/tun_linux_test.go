//go:build linux && with_gvisor

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/netlink"
	ST "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

func pingEcho(network, destination string, timeout time.Duration) error {
	conn, err := net.DialTimeout(network, destination, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	message := append([]byte{8, 0, 0, 0, 0x12, 0x34, 0, 1}, []byte("crow-peer-echo")...)
	ipv6 := strings.HasPrefix(network, "ip6:")
	source := netip.Addr{}
	dest := netip.MustParseAddr(destination)
	if ipv6 {
		message[0] = 128
		source, err = netip.ParseAddr(conn.LocalAddr().String())
		if err != nil {
			return err
		}
		binary.BigEndian.PutUint16(message[2:4], icmp6Checksum(source, dest, message))
	} else {
		binary.BigEndian.PutUint16(message[2:4], internetChecksum(message))
	}
	if _, err := conn.Write(message); err != nil {
		return err
	}
	reply := make([]byte, 65535)
	n, err := conn.Read(reply)
	if err != nil {
		return err
	}
	if n >= 20 && reply[0]>>4 == 4 {
		headerLength := int(reply[0]&15) * 4
		if headerLength < 20 || headerLength > n || internetChecksum(reply[:headerLength]) != 0 {
			return errors.New("invalid IPv4 Echo Reply header")
		}
		reply, n = reply[headerLength:], n-headerLength
	}
	validType, validChecksum := byte(0), internetChecksum(reply[:n]) == 0
	if ipv6 {
		validType, validChecksum = 129, icmp6Checksum(dest, source, reply[:n]) == 0
	}
	if n != len(message) || reply[0] != validType || reply[1] != 0 || !validChecksum || !bytes.Equal(reply[4:n], message[4:]) {
		return fmt.Errorf("invalid ICMP Echo Reply: %x", reply[:n])
	}
	return nil
}

func TestFlowFilter(t *testing.T) {
	vip := netip.MustParseAddr("10.203.0.2")
	handler := flowHandler{routes: map[netip.Addr]struct{}{vip: {}}}
	for _, test := range []struct {
		protocol uint8
		address  string
		want     ST.FlowAction
	}{
		{unix.IPPROTO_TCP, "10.203.0.2:22", ST.ActionAccept},
		{unix.IPPROTO_UDP, "10.203.0.2:53", ST.ActionAccept},
		{unix.IPPROTO_TCP, "10.203.0.3:22", ST.ActionReject},
		{unix.IPPROTO_ICMP, "10.203.0.2:0", ST.ActionReject},
	} {
		result := handler.JudgeFlow(test.protocol, netip.AddrPort{}, netip.MustParseAddrPort(test.address), nil)
		if result.Action != test.want {
			t.Errorf("%d %s: got %v; want %v", test.protocol, test.address, result.Action, test.want)
		}
	}
}

func TestNetworkFlowFilter(t *testing.T) {
	handler := flowHandler{network: netip.MustParsePrefix("10.253.240.0/24")}
	for _, test := range []struct {
		protocol uint8
		address  string
		want     ST.FlowAction
	}{
		{unix.IPPROTO_TCP, "10.253.240.2:22", ST.ActionAccept},
		{unix.IPPROTO_UDP, "10.253.240.3:53", ST.ActionAccept},
		{unix.IPPROTO_TCP, "10.253.240.200:80", ST.ActionAccept},
		{unix.IPPROTO_TCP, "10.253.241.2:22", ST.ActionReject},
		{unix.IPPROTO_TCP, "[fd42:253:240::2]:22", ST.ActionReject},
		{unix.IPPROTO_ICMP, "10.253.240.2:0", ST.ActionReject},
	} {
		result := handler.JudgeFlow(test.protocol, netip.AddrPort{}, netip.MustParseAddrPort(test.address), nil)
		if result.Action != test.want {
			t.Errorf("%d %s: got %v; want %v", test.protocol, test.address, result.Action, test.want)
		}
	}
}

func TestNonDefaultRoutePrefix(t *testing.T) {
	for _, network := range []*net.IPNet{
		nil,
		{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		{IP: net.IPv4zero, Mask: net.IPMask{255, 0, 255, 0}},
	} {
		if prefix, ok := nonDefaultRoutePrefix(network); ok {
			t.Fatalf("accepted non-network/default route: %v", prefix)
		}
	}
	if prefix, ok := nonDefaultRoutePrefix(&net.IPNet{
		IP: net.IPv4(10, 203, 0, 200), Mask: net.CIDRMask(24, 32),
	}); !ok || prefix != netip.MustParsePrefix("10.203.0.0/24") {
		t.Fatalf("IPv4 prefix normalization: %v %v", prefix, ok)
	}
}

// TestTUNIntegration is opt-in because it creates a Linux TUN. It always
// re-executes into a new network namespace before changing any network state:
//
//	CROW_TUN_TEST=1 go test -tags with_gvisor ./internal/tun -run TestTUNIntegration -v
//
// Alternatively cross-compile this test on a build machine and execute the
// resulting binary with CROW_TUN_TEST=1 on Linux. The runner needs unshare,
// /dev/net/tun, and permission to create a network namespace.
func TestTUNIntegration(t *testing.T) {
	if os.Getenv("CROW_TUN_TEST") != "1" {
		t.Skip("set CROW_TUN_TEST=1 to run the isolated Linux TUN integration test")
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	parentNamespace := os.Getenv("CROW_TUN_TEST_PARENT_NS")
	if parentNamespace == "" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "unshare", "--net", "--", executable, "-test.run=^TestTUNIntegration$", "-test.v")
		command.Env = append(os.Environ(), "CROW_TUN_TEST_PARENT_NS="+namespace)
		output, err := command.CombinedOutput()
		t.Logf("isolated runner:\n%s", output)
		if err != nil {
			t.Fatalf("isolated runner failed: %v; requires unshare and CAP_SYS_ADMIN/CAP_NET_ADMIN", err)
		}
		return
	}
	if parentNamespace == namespace {
		t.Fatal("refusing network changes: test has not entered a new network namespace")
	}
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatal(err)
	}
	tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	go func() {
		for {
			conn, err := tcpListener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	udpListener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpListener.Close()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := udpListener.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = udpListener.WriteTo(buffer[:n], from)
		}
	}()
	options := testOptions()
	options.Dialer = testMapDialer{}
	options.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	var echoAvailable atomic.Bool
	echoAvailable.Store(true)
	var echoCalls atomic.Int32
	options.Echo = func(ctx context.Context, destination netip.Addr, body []byte) ([]byte, error) {
		echoCalls.Add(1)
		if destination != netip.MustParseAddr("10.203.0.2") || !echoAvailable.Load() {
			return nil, errors.New("peer offline")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
			return body, nil
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	device, err := Start(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()

	t.Run("tcp", func(t *testing.T) {
		target := fmt.Sprintf("10.203.0.2:%d", tcpListener.Addr().(*net.TCPAddr).Port)
		conn, err := net.DialTimeout("tcp4", target, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		payload := bytes.Repeat([]byte("crow-tcp"), 1000)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(reply, payload) {
			t.Fatal("TCP echo payload differs")
		}
	})
	t.Run("udp", func(t *testing.T) {
		target := fmt.Sprintf("10.203.0.2:%d", udpListener.LocalAddr().(*net.UDPAddr).Port)
		conn, err := net.DialTimeout("udp4", target, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		payload := bytes.Repeat([]byte("crow-udp"), 64)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 65535)
		n, err := conn.Read(reply)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(reply[:n], payload) {
			t.Fatal("UDP datagram differs")
		}
	})
	t.Run("echo-waits-for-peer", func(t *testing.T) {
		started := time.Now()
		if err := pingEcho("ip4:icmp", "10.203.0.2", 2*time.Second); err != nil {
			t.Fatal(err)
		}
		if time.Since(started) < 50*time.Millisecond || echoCalls.Load() != 1 {
			t.Fatal("Echo Reply did not wait for the peer's response")
		}
	})
	t.Run("echo-offline-does-not-answer", func(t *testing.T) {
		echoAvailable.Store(false)
		defer echoAvailable.Store(true)
		if err := pingEcho("ip4:icmp", "10.203.0.2", 200*time.Millisecond); err == nil {
			t.Fatal("offline peer unexpectedly answered ping")
		}
		if echoCalls.Load() != 2 {
			t.Fatal("offline ping did not reach the callback")
		}
	})
	t.Run("no-subnet-or-default-route", func(t *testing.T) {
		link, err := netlink.LinkByName(options.Name)
		if err != nil {
			t.Fatal(err)
		}
		routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 || routes[0].Dst == nil || routes[0].Dst.String() != options.Routes[0].String() {
			t.Fatalf("unexpected TUN routes: %v", routes)
		}
	})
	t.Run("cancel-cleans-up", func(t *testing.T) {
		cancel()
		deadline := time.Now().Add(3 * time.Second)
		for {
			_, err := net.InterfaceByName(options.Name)
			if err != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("TUN interface remains after cancellation")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := device.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("network-mode-without-static-peers", func(t *testing.T) {
		networkOptions := options
		networkOptions.Network = netip.MustParsePrefix("10.253.240.0/24")
		networkOptions.Address = netip.MustParsePrefix("10.253.240.254/32")
		networkOptions.Routes = nil
		device, err := Start(context.Background(), networkOptions)
		if err != nil {
			t.Fatal(err)
		}
		defer device.Close()
		link, err := netlink.LinkByName(networkOptions.Name)
		if err != nil {
			t.Fatal(err)
		}
		routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 || routes[0].Dst == nil || routes[0].Dst.String() != networkOptions.Network.String() {
			t.Fatalf("network mode installed unexpected routes: %v", routes)
		}
		for _, host := range []string{"10.253.240.2", "10.253.240.3"} {
			conn, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", host, tcpListener.Addr().(*net.TCPAddr).Port), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			payload := []byte("dynamic-peer-" + host)
			if _, err := conn.Write(payload); err != nil {
				conn.Close()
				t.Fatal(err)
			}
			reply := make([]byte, len(payload))
			_, err = io.ReadFull(conn, reply)
			conn.Close()
			if err != nil || !bytes.Equal(reply, payload) {
				t.Fatalf("dynamic TCP address failed: %q %v", reply, err)
			}
		}
		conn, err := net.DialTimeout("udp4", fmt.Sprintf("10.253.240.3:%d", udpListener.LocalAddr().(*net.UDPAddr).Port), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("dynamic-udp")); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		reply := make([]byte, 64)
		n, err := conn.Read(reply)
		conn.Close()
		if err != nil || string(reply[:n]) != "dynamic-udp" {
			t.Fatalf("dynamic UDP address failed: %q %v", reply[:n], err)
		}
		if err := device.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := net.InterfaceByName(networkOptions.Name); err == nil {
			t.Fatal("network mode interface remains after close")
		}
	})
	t.Run("ipv6-echo-waits-for-peer", func(t *testing.T) {
		options := options
		options.Address = netip.MustParsePrefix("fd42:253:240::fe/128")
		options.Network = netip.MustParsePrefix("fd42:253:240::/64")
		options.Routes = nil
		var calls atomic.Int32
		options.Echo = func(ctx context.Context, destination netip.Addr, body []byte) ([]byte, error) {
			calls.Add(1)
			if destination != netip.MustParseAddr("fd42:253:240::2") {
				return nil, errors.New("peer offline")
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(25 * time.Millisecond):
				return body, nil
			}
		}
		device, err := Start(context.Background(), options)
		if err != nil {
			t.Fatal(err)
		}
		defer device.Close()
		started := time.Now()
		if err := pingEcho("ip6:ipv6-icmp", "fd42:253:240::2", 2*time.Second); err != nil {
			t.Fatal(err)
		}
		if time.Since(started) < 25*time.Millisecond || calls.Load() != 1 {
			t.Fatal("IPv6 Echo Reply did not wait for peer")
		}
		if err := pingEcho("ip6:ipv6-icmp", "fd42:253:240::3", 200*time.Millisecond); err == nil {
			t.Fatal("unallocated IPv6 address answered ping")
		}
	})
	for _, tc := range []struct {
		name, route string
		table       int
		network     bool
	}{
		{"same-host-route", "10.203.0.2/32", unix.RT_TABLE_MAIN, false},
		{"broader-main-route", "10.0.0.0/8", unix.RT_TABLE_MAIN, false},
		{"broader-policy-route", "10.203.0.0/16", 123, false},
		{"unused-address-in-pool", "10.203.0.200/32", unix.RT_TABLE_MAIN, true},
	} {
		t.Run("conflict-preserves-"+tc.name, func(t *testing.T) {
			existing := netlink.Route{
				LinkIndex: loopback.Attrs().Index,
				Dst:       prefixNet(netip.MustParsePrefix(tc.route)),
				Scope:     netlink.SCOPE_LINK,
				Table:     tc.table,
				Protocol:  unix.RTPROT_STATIC,
			}
			if err := netlink.RouteAdd(&existing); err != nil {
				t.Fatal(err)
			}
			defer netlink.RouteDel(&existing)
			attempt := options
			if tc.network {
				attempt.Network = netip.MustParsePrefix("10.203.0.0/24")
			}
			device, err := Start(context.Background(), attempt)
			if err == nil {
				_ = device.Close()
				t.Fatal("TUN start unexpectedly accepted an existing conflicting route")
			}
			if !strings.Contains(err.Error(), "existing routes are not replaced") {
				t.Fatalf("unexpected error: %v", err)
			}
			if _, err := net.InterfaceByName(options.Name); err == nil {
				t.Fatal("failed TUN start left its interface behind")
			}
			routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &existing, netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE)
			if err != nil {
				t.Fatal(err)
			}
			if len(routes) != 1 || routes[0].LinkIndex != existing.LinkIndex {
				t.Fatalf("pre-existing route was modified: %v", routes)
			}
		})
	}
	t.Run("interface-prefix-conflict", func(t *testing.T) {
		existing := &netlink.Addr{
			IPNet: prefixNet(netip.MustParsePrefix("10.203.0.200/24")),
			Flags: unix.IFA_F_NOPREFIXROUTE,
		}
		if err := netlink.AddrAdd(loopback, existing); err != nil {
			t.Fatal(err)
		}
		defer netlink.AddrDel(loopback, existing)
		if err := checkSystemConflicts(options); err == nil || !strings.Contains(err.Error(), "interface index") {
			t.Fatalf("existing interface prefix not detected: %v", err)
		}
	})
	t.Run("default-route-allowed", func(t *testing.T) {
		existing := &netlink.Route{
			LinkIndex: loopback.Attrs().Index,
			Dst:       prefixNet(netip.MustParsePrefix("0.0.0.0/0")),
			Scope:     netlink.SCOPE_LINK,
			Table:     unix.RT_TABLE_MAIN,
		}
		if err := netlink.RouteAdd(existing); err != nil {
			t.Fatal(err)
		}
		defer netlink.RouteDel(existing)
		if err := checkSystemConflicts(options); err != nil {
			t.Fatalf("default route treated as pool conflict: %v", err)
		}
	})
}

type testMapDialer struct{}

func (testMapDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", destination.Port))
}

func (testMapDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var config net.ListenConfig
	conn, err := config.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &testPacketConn{PacketConn: conn, destination: destination}, nil
}

type testPacketConn struct {
	net.PacketConn
	destination M.Socksaddr
}

func (c *testPacketConn) WriteTo(payload []byte, destination net.Addr) (int, error) {
	target := M.SocksaddrFromNet(destination)
	return c.PacketConn.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(target.Port)})
}

func (c *testPacketConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	n, _, err := c.PacketConn.ReadFrom(payload)
	return n, c.destination.UDPAddr(), err
}
