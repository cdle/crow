package tunnel

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	crowsocks "crow/internal/socks"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func startSOCKS(t *testing.T, ctx context.Context, dialer N.Dialer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- crowsocks.Serve(ctx, ln, dialer, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("SOCKS shutdown blocked")
		}
	})
	return ln.Addr().String()
}

func socksRequest(t *testing.T, addr string, command byte, dest M.Socksaddr) (net.Conn, M.Socksaddr) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	var response [2]byte
	if _, err = io.ReadFull(conn, response[:]); err != nil || response != [2]byte{5, 0} {
		conn.Close()
		t.Fatalf("SOCKS greeting: %v %v", response, err)
	}
	if err := socks5.WriteRequest(conn, socks5.Request{Command: command, Destination: dest}); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	result, err := socks5.ReadResponse(varbin.StubReader(conn))
	if err != nil || result.ReplyCode != 0 {
		conn.Close()
		t.Fatalf("SOCKS request: %+v %v", result, err)
	}
	return conn, result.Bind
}

func TestSOCKSThroughMuxServerFirstAndHalfClose(t *testing.T) {
	server, client, ctx := testPair(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Write([]byte("banner"))
				request, err := io.ReadAll(conn)
				if err == nil {
					_, _ = conn.Write(append([]byte("response:"), request...))
				}
			}()
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	for _, direction := range []struct {
		name, ip string
		dialer   N.Dialer
	}{
		{"forward", "10.203.0.1", client}, {"reverse", "10.203.0.2", server},
	} {
		t.Run(direction.name, func(t *testing.T) {
			proxy := startSOCKS(t, ctx, direction.dialer)
			conn, _ := socksRequest(t, proxy, socks5.CommandConnect, M.Socksaddr{Addr: netip.MustParseAddr(direction.ip), Port: port})
			defer conn.Close()
			banner := make([]byte, 6)
			if _, err := io.ReadFull(conn, banner); err != nil {
				t.Fatal(err)
			}
			if string(banner) != "banner" {
				t.Fatalf("banner %q", banner)
			}
			if _, err := conn.Write([]byte("request")); err != nil {
				t.Fatal(err)
			}
			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			reply, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			if string(reply) != "response:request" {
				t.Fatalf("half-close lost response: %q", reply)
			}
		})
	}
}

func TestSOCKSUDPMuxEmptyAndMultiplePorts(t *testing.T) {
	server, client, ctx := testPair(t)
	ports := []uint16{udpEcho(t), udpEcho(t)}
	for _, direction := range []struct {
		name, ip string
		dialer   N.Dialer
	}{
		{"forward", "10.203.0.1", client}, {"reverse", "10.203.0.2", server},
	} {
		t.Run(direction.name, func(t *testing.T) {
			proxy := startSOCKS(t, ctx, direction.dialer)
			control, bind := socksRequest(t, proxy, socks5.CommandUDPAssociate, M.ParseSocksaddr("0.0.0.0:0"))
			defer control.Close()
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			for i, payload := range []string{"", "second-port", "third-packet"} {
				dest := M.Socksaddr{Addr: netip.MustParseAddr(direction.ip), Port: ports[i%2]}
				packet := buf.New()
				_, _ = packet.Write([]byte{0, 0, 0})
				if err := M.SocksaddrSerializer.WriteAddrPort(packet, dest); err != nil {
					t.Fatal(err)
				}
				_, _ = packet.Write([]byte(payload))
				if _, err := conn.WriteTo(packet.Bytes(), bind.UDPAddr()); err != nil {
					t.Fatal(err)
				}
				packet.Release()
				raw := make([]byte, 65535)
				n, _, err := conn.ReadFrom(raw)
				if err != nil {
					t.Fatal(err)
				}
				if n < 3 {
					t.Fatal("short UDP SOCKS packet")
				}
				reply := buf.As(raw[3:n])
				got, err := M.SocksaddrSerializer.ReadAddrPort(reply)
				if err != nil || got != dest || string(reply.Bytes()) != payload {
					t.Fatalf("UDP roundtrip: %v %q %v", got, reply.Bytes(), err)
				}
			}
		})
	}
}
