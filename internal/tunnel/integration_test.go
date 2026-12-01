package tunnel

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"crow/internal/config"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const testUUID = "00112233-4455-4677-8899-aabbccddeeff"

func testPair(t *testing.T) (*Server, *Client, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		Mode: "server", Listen: "127.0.0.1:0", VirtualIP: "10.203.0.1",
		TLS:   config.TLS{InsecurePlaintext: true},
		Peers: []config.Peer{{Name: "a", UUID: testUUID, VirtualIP: "10.203.0.2"}},
	}
	server, err := NewServer(cfg, log)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(), UUID: testUUID,
		TLS: config.TLS{InsecurePlaintext: true}}, log)
	if err != nil {
		server.Close()
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- server.Serve(ctx) }()
	go func() { done <- client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		server.Close()
		client.Close()
		for i := 0; i < 2; i++ {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(5 * time.Second):
				t.Error("tunnel shutdown timed out")
			}
		}
	})
	return server, client, ctx
}

func tcpEcho(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func udpEcho(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo(buf[:n], addr)
		}
	}()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

func TestBidirectionalTCPUDPAndMultiplex(t *testing.T) {
	server, client, ctx := testPair(t)
	tcpPort, udpPort := tcpEcho(t), udpEcho(t)
	for _, direction := range []struct {
		name, ip string
		dialer   N.Dialer
	}{
		{"forward", "10.203.0.1", client}, {"reverse", "10.203.0.2", server},
	} {
		t.Run(direction.name, func(t *testing.T) {
			dest := M.Socksaddr{Addr: netip.MustParseAddr(direction.ip), Port: tcpPort}
			var wg sync.WaitGroup
			for i := 0; i < 24; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					conn, err := direction.dialer.DialContext(ctx, "tcp", dest)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					// h2mux net.Conn deadlines are library-specific; the test's
					// root context also closes every carrier on timeout.
					_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
					payload := []byte("multiplexed-stream-payload")
					if _, err = conn.Write(payload); err != nil {
						t.Error(err)
						return
					}
					got := make([]byte, len(payload))
					if _, err = io.ReadFull(conn, got); err != nil {
						t.Error(err)
						return
					}
					if string(got) != string(payload) {
						t.Error("TCP payload corruption")
					}
				}()
			}
			wg.Wait()
			dest.Port = udpPort
			packet, err := direction.dialer.ListenPacket(ctx, dest)
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			_ = packet.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = packet.WriteTo([]byte("udp-datagram"), dest.UDPAddr()); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 100)
			n, from, err := packet.ReadFrom(buffer)
			if err != nil {
				t.Fatal(err)
			}
			if string(buffer[:n]) != "udp-datagram" || M.SocksaddrFromNet(from) != dest {
				t.Fatalf("UDP corruption or lost virtual source: %q %v", buffer[:n], from)
			}
		})
	}
	stats := server.Stats()
	if stats.ForwardTransports != 1 || stats.ReverseTransports != 1 {
		t.Fatalf("24 TCP and UDP streams did not reuse one carrier each: %+v", stats)
	}
}

func TestWrongUUIDRejected(t *testing.T) {
	server, _, ctx := testPair(t)
	client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(),
		UUID: "11112233-4455-4677-8899-aabbccddeeff", TLS: config.TLS{InsecurePlaintext: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr("10.203.0.1:80"))
	if err == nil {
		defer conn.Close()
		_, err = conn.Write([]byte("invalid"))
		if err == nil {
			_, err = conn.Read(make([]byte, 1))
		}
	}
	if err == nil {
		t.Fatal("wrong UUID unexpectedly accepted")
	}
	if server.Stats().Rejected == 0 {
		t.Fatal("rejection was not accounted")
	}
}

func TestReverseReconnect(t *testing.T) {
	server, client, ctx := testPair(t)
	dest := M.Socksaddr{Addr: netip.MustParseAddr("10.203.0.2"), Port: tcpEcho(t)}
	check := func() {
		conn, err := server.DialContext(ctx, "tcp", dest)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatal(err)
		}
	}
	check()
	server.peers[0].mux.Reset()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for client.Stats().ReverseTransports < 2 {
		select {
		case <-deadline.C:
			t.Fatal("client did not reconnect")
		case <-ticker.C:
		}
	}
	check()
}

func TestClientCloseStopsRunAndRejectsNewConnections(t *testing.T) {
	_, client, ctx := testPair(t)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr("10.203.0.1:80")); err == nil {
		conn.Close()
		t.Fatal("closed client accepted a new connection")
	}
	if conn, err := client.ListenPacket(ctx, M.ParseSocksaddr("10.203.0.1:53")); err == nil {
		conn.Close()
		t.Fatal("closed client accepted a UDP association")
	}
}

func TestMuxReportsTargetFailureBeforeReturningConnection(t *testing.T) {
	server, client, ctx := testPair(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	for _, item := range []struct {
		dialer N.Dialer
		ip     string
	}{
		{client, "10.203.0.1"}, {server, "10.203.0.2"},
	} {
		conn, err := item.dialer.DialContext(ctx, "tcp", M.Socksaddr{Addr: netip.MustParseAddr(item.ip), Port: port})
		if err == nil {
			conn.Close()
			t.Fatal("refused target reported as connected")
		}
	}
}

func TestUnusedReverseCarrierCloses(t *testing.T) {
	server, client, ctx := testPair(t)
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for server.Stats().ReverseTransports == 0 {
		select {
		case <-deadline.C:
			t.Fatal("no reverse carrier registered")
		case <-tick.C:
		}
	}
	client.Close()
	for {
		server.mu.Lock()
		count := len(server.active)
		server.mu.Unlock()
		if count == 0 {
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("unused carrier retained after A shutdown")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}
