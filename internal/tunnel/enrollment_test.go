package tunnel

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"crow/internal/config"
	M "github.com/sagernet/sing/common/metadata"
)

func TestEnrollmentPersistsIdentityAndAddress(t *testing.T) {
	dir := t.TempDir()
	const joinKey = "public-test-enrollment-secret"
	serverConfig := config.Config{Mode: "server", Listen: "127.0.0.1:0",
		Network: config.DefaultNetwork, JoinKey: joinKey, StateFile: filepath.Join(dir, "server.state.json"),
		TLS: config.TLS{InsecurePlaintext: true}}
	clientPaths := []string{filepath.Join(dir, "a1.state.json"), filepath.Join(dir, "a2.state.json")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tcpPort := tcpEcho(t)
	var identities [2]string
	var originalIPs [2]netip.Addr
	run := func(network string, order []int, moved bool) {
		t.Helper()
		serverConfig.Network = network
		server, err := NewServer(serverConfig, log)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		done := make(chan error, 3)
		go func() { done <- server.Serve(ctx) }()
		clients := make([]*Client, 0, 2)
		defer func() {
			cancel()
			for _, client := range clients {
				client.Close()
			}
			server.Close()
			for i := 0; i < 1+len(clients); i++ {
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(3 * time.Second):
					t.Error("enrollment shutdown timed out")
				}
			}
		}()
		for _, index := range order {
			client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(),
				JoinKey: joinKey, StateFile: clientPaths[index], TLS: config.TLS{InsecurePlaintext: true}}, log)
			if err != nil {
				t.Fatal(err)
			}
			clients = append(clients, client)
			if identities[index] == "" {
				identities[index] = client.carrier.uuid.String()
			} else if identities[index] != client.carrier.uuid.String() {
				t.Fatal("A generated a new identity on restart")
			}
			go func() { done <- client.Run(ctx) }()
			// Forward dialing triggers authenticated registration immediately.
			dest := M.Socksaddr{Addr: netip.MustParsePrefix(network).Addr().Next(), Port: tcpPort}
			conn, err := client.DialContext(ctx, "tcp", dest)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = conn.Write([]byte("enroll")); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, 6)
			if _, err = io.ReadFull(conn, response); err != nil {
				t.Fatal(err)
			}
			conn.Close()
			ip := server.leases.Leases()[client.carrier.uuid]
			if originalIPs[index].IsValid() {
				if !moved && originalIPs[index] != ip {
					t.Fatal("same-network lease changed after restart")
				}
				if moved && originalIPs[index] == ip {
					t.Fatal("network change did not reallocate address")
				}
			} else {
				originalIPs[index] = ip
			}
			reverse, err := server.DialContext(ctx, "tcp", M.Socksaddr{Addr: ip, Port: tcpPort})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = reverse.Write([]byte("reverse")); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 7)
			if _, err = io.ReadFull(reverse, reply); err != nil {
				t.Fatal(err)
			}
			reverse.Close()
		}
		if len(server.leases.Leases()) != 2 {
			t.Fatal("concurrent enrollment duplicated a lease")
		}
		unallocated := netip.MustParsePrefix(network).Addr().Next().Next().Next().Next()
		if conn, err := server.DialContext(ctx, "tcp", M.Socksaddr{Addr: unallocated, Port: tcpPort}); err == nil {
			conn.Close()
			t.Fatal("unallocated pool destination was not rejected")
		}
	}
	run(config.DefaultNetwork, []int{0, 1}, false)
	run(config.DefaultNetwork, []int{1, 0}, false)
	run("10.242.81.0/24", []int{1, 0}, true)
	if _, err := os.Stat(serverConfig.StateFile + ".bak"); err != nil {
		t.Fatal("network-change backup missing", err)
	}
}

func TestWrongJoinKeyDoesNotCreateLease(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	server, err := NewServer(config.Config{Mode: "server", Listen: "127.0.0.1:0",
		JoinKey: "correct-public-test-key", StateFile: filepath.Join(dir, "server.json"),
		TLS: config.TLS{InsecurePlaintext: true}}, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	defer func() { cancel(); server.Close(); <-done }()
	client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(),
		JoinKey: "incorrect-public-test-key", StateFile: filepath.Join(dir, "client.json"),
		TLS: config.TLS{InsecurePlaintext: true}}, log)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr("10.253.240.1:80")); err == nil {
		conn.Close()
		t.Fatal("invalid enrollment key accepted")
	}
	if len(server.leases.Leases()) != 0 {
		t.Fatal("invalid enrollment consumed an address")
	}
}
