package tunnel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"crow/internal/config"
	"crow/internal/wire"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

// The two targets use the SAME port on different loopback addresses. Distinct
// replies prove VIP routing selects the correct peer, not merely an open port.
func TestMultiplePeersTCPUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	id2, _ := wire.ParseUUID(testUUID)
	id2[0]++
	peers := []config.Peer{
		{Name: "a1", UUID: testUUID, VirtualIP: "10.203.0.2"},
		{Name: "a2", UUID: id2.String(), VirtualIP: "10.203.0.3"},
	}
	server, err := NewServer(config.Config{
		Mode: "server", Listen: "127.0.0.1:0", VirtualIP: "10.203.0.1", Peers: peers,
		TLS: config.TLS{InsecurePlaintext: true},
	}, log)
	if err != nil {
		t.Fatal(err)
	}
	clients := make([]*Client, 0, 2)
	done := make(chan error, 3)
	go func() { done <- server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		server.Close()
		for _, client := range clients {
			client.Close()
		}
		for i := 0; i < 1+len(clients); i++ {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(3 * time.Second):
				t.Error("multi-peer shutdown timed out")
			}
		}
	})
	targets := []string{"127.0.0.1", "::1"}
	var port int
	for i, peer := range peers {
		network := "tcp4"
		if i == 1 {
			network = "tcp6"
		}
		listener, err := net.Listen(network, net.JoinHostPort(targets[i], fmt.Sprint(port)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		port = listener.Addr().(*net.TCPAddr).Port
		marker := peer.Name
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_, _ = io.WriteString(conn, marker)
				}()
			}
		}()
		packet, err := net.ListenPacket("udp", net.JoinHostPort(targets[i], fmt.Sprint(port)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { packet.Close() })
		go func() {
			data := make([]byte, 512)
			for {
				n, from, err := packet.ReadFrom(data)
				if err != nil {
					return
				}
				_, _ = packet.WriteTo(append([]byte(marker+":"), data[:n]...), from)
			}
		}()
		client, err := NewClient(config.Config{
			Mode: "client", Server: server.Addr().String(), UUID: peer.UUID,
			TargetHost: targets[i], TLS: config.TLS{InsecurePlaintext: true},
		}, log)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, client)
		go func() { done <- client.Run(ctx) }()
	}
	for i, peer := range peers {
		t.Run("B-to-"+peer.Name, func(t *testing.T) {
			dest := M.Socksaddr{Addr: netip.MustParseAddr(peer.VirtualIP), Port: uint16(port)}
			conn, err := server.DialContext(ctx, "tcp", dest)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			data, err := io.ReadAll(conn)
			if err != nil || string(data) != peer.Name {
				t.Fatalf("wrong peer: got %q, err %v", data, err)
			}
		})
		t.Run(peer.Name+"-to-other-through-SOCKS", func(t *testing.T) {
			other := peers[1-i]
			proxy := startSOCKS(t, ctx, clients[i])
			conn, _ := socksRequest(t, proxy, socks5.CommandConnect,
				M.Socksaddr{Addr: netip.MustParseAddr(other.VirtualIP), Port: uint16(port)})
			defer conn.Close()
			data, err := io.ReadAll(conn)
			if err != nil || string(data) != other.Name {
				t.Fatalf("cross-peer SOCKS: got %q, err %v", data, err)
			}
		})
	}
	t.Run("one-UDP-association-to-both-peers", func(t *testing.T) {
		packet, err := clients[0].ListenPacket(ctx, M.Socksaddr{})
		if err != nil {
			t.Fatal(err)
		}
		defer packet.Close()
		for _, index := range []int{1, 0, 1, 0} {
			peer := peers[index]
			dest := M.Socksaddr{Addr: netip.MustParseAddr(peer.VirtualIP), Port: uint16(port)}
			if _, err := packet.WriteTo([]byte("hello"), dest.UDPAddr()); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 512)
			n, from, err := packet.ReadFrom(data)
			if err != nil {
				t.Fatal(err)
			}
			if string(data[:n]) != peer.Name+":hello" || M.SocksaddrFromNet(from).Unwrap() != dest {
				t.Fatalf("cross-peer UDP: %q from %v, wanted %v", data[:n], from, dest)
			}
		}
	})
	stats := server.Stats()
	if stats.ForwardTransports != 2 || stats.ReverseTransports != 2 {
		t.Fatalf("expected one carrier per direction per peer: %+v", stats)
	}
}
