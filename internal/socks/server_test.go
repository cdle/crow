package socks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func TestTCPConnectAndHalfClose(t *testing.T) {
	backend := startTCPBackend(t, func(conn net.Conn) {
		payload, err := io.ReadAll(conn)
		if err == nil {
			_, _ = conn.Write(append([]byte("reply:"), payload...))
		}
	})
	proxy := startProxy(t, N.SystemDialer)
	// The domain is deliberately passed through SOCKS, rather than resolved by
	// the test client. The backend only responds after receiving a half-close.
	_, port, _ := net.SplitHostPort(backend)
	conn := socksRequest(t, proxy.addr, socks5.CommandConnect,
		M.ParseSocksaddr(net.JoinHostPort("localhost", port)))
	defer conn.Close()
	if _, err := conn.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "reply:request" {
		t.Fatalf("reply = %q", payload)
	}
}

func TestTCPServerSendsFirst(t *testing.T) {
	backend := startTCPBackend(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("server-greeting"))
	})
	proxy := startProxy(t, N.SystemDialer)
	conn := socksRequest(t, proxy.addr, socks5.CommandConnect, M.ParseSocksaddr(backend))
	defer conn.Close()
	payload, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "server-greeting" {
		t.Fatalf("greeting = %q", payload)
	}
}

func TestDialFailureIsReported(t *testing.T) {
	proxy := startProxy(t, &failedDialer{})
	conn := dialProxy(t, proxy.addr)
	defer conn.Close()
	greet(t, conn)
	if err := socks5.WriteRequest(conn, socks5.Request{
		Command:     socks5.CommandConnect,
		Destination: M.ParseSocksaddr("127.0.0.1:9"),
	}); err != nil {
		t.Fatal(err)
	}
	response, err := socks5.ReadResponse(varbin.StubReader(conn))
	if err != nil {
		t.Fatal(err)
	}
	if response.ReplyCode != socks5.ReplyCodeConnectionRefused {
		t.Fatalf("reply = %d", response.ReplyCode)
	}
}

func TestUDPAssociateMultipleDestinationsAndSourcePinning(t *testing.T) {
	first := startUDPBackend(t, "one:")
	second := startUDPBackend(t, "two:")
	for _, requestedPort := range []bool{false, true} {
		t.Run(strconv.FormatBool(requestedPort), func(t *testing.T) {
			proxy := startProxy(t, &resolvingDialer{})
			client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			requested := M.ParseSocksaddr("0.0.0.0:0")
			if requestedPort {
				requested.Port = uint16(client.LocalAddr().(*net.UDPAddr).Port)
			}
			control, relay := udpAssociation(t, proxy.addr, requested)
			defer control.Close()
			roundTripUDP(t, client, relay, M.ParseSocksaddr(first), "", "one:")
			roundTripUDP(t, client, relay, M.ParseSocksaddr(first), "hello", "one:hello")
			_, secondPort, _ := net.SplitHostPort(second)
			roundTripUDP(t, client, relay,
				M.ParseSocksaddr(net.JoinHostPort("localhost", secondPort)), "world", "two:world")

			other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			packet := makeDatagram(t, M.ParseSocksaddr(first), "wrong-source")
			if _, err := other.WriteToUDP(packet, relay); err != nil {
				t.Fatal(err)
			}
			_ = other.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err := other.ReadFromUDP(make([]byte, 100)); !isTimeout(err) {
				t.Fatalf("unassociated source should not receive data: %v", err)
			}
			// If the source check were missing, its reply would be queued on the
			// legitimate socket and would make this next assertion fail.
			roundTripUDP(t, client, relay, M.ParseSocksaddr(first), "after-pin", "one:after-pin")

			fragment := makeDatagram(t, M.ParseSocksaddr(first), "fragment")
			fragment[2] = 1
			_, _ = client.WriteToUDP(fragment, relay)
			roundTripUDP(t, client, relay, M.ParseSocksaddr(second), "after-fragment", "two:after-fragment")
		})
	}
}

func TestUDPAssociationEndsWithControlConnection(t *testing.T) {
	dialer := &closingDialer{closed: make(chan struct{})}
	proxy := startProxy(t, dialer)
	control, _ := udpAssociation(t, proxy.addr, M.ParseSocksaddr("0.0.0.0:0"))
	_ = control.Close()
	select {
	case <-dialer.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP transport remained open after TCP control connection closed")
	}
}

func TestProtocolRejections(t *testing.T) {
	proxy := startProxy(t, N.SystemDialer)
	t.Run("authentication", func(t *testing.T) {
		conn := dialProxy(t, proxy.addr)
		defer conn.Close()
		_, _ = conn.Write([]byte{5, 1, 2})
		var response [2]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil {
			t.Fatal(err)
		}
		if response != [2]byte{5, 255} {
			t.Fatalf("authentication response = %v", response)
		}
	})
	tests := []struct {
		name    string
		request []byte
		code    byte
	}{
		{"bind", []byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 80}, socks5.ReplyCodeUnsupported},
		{"reserved", []byte{5, 1, 1, 1}, socks5.ReplyCodeFailure},
		{"address-type", []byte{5, 1, 0, 99}, socks5.ReplyCodeAddressTypeUnsupported},
		{"empty-domain", []byte{5, 1, 0, 3, 0}, socks5.ReplyCodeFailure},
		{"zero-port", []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}, socks5.ReplyCodeFailure},
		{"other-udp-source", []byte{5, 3, 0, 1, 127, 0, 0, 2, 0, 0}, socks5.ReplyCodeNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := dialProxy(t, proxy.addr)
			defer conn.Close()
			greet(t, conn)
			if _, err := conn.Write(tt.request); err != nil {
				t.Fatal(err)
			}
			response, err := socks5.ReadResponse(varbin.StubReader(conn))
			if err != nil {
				t.Fatal(err)
			}
			if response.ReplyCode != tt.code {
				t.Fatalf("reply code = %d, want %d", response.ReplyCode, tt.code)
			}
		})
	}
}

func TestShutdownClosesActiveAndIncompleteConnections(t *testing.T) {
	backend := startTCPBackend(t, func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	})
	proxy := startProxy(t, N.SystemDialer)
	incomplete := dialProxy(t, proxy.addr)
	defer incomplete.Close()
	_, _ = incomplete.Write([]byte{5})
	active := socksRequest(t, proxy.addr, socks5.CommandConnect, M.ParseSocksaddr(backend))
	defer active.Close()
	control, _ := udpAssociation(t, proxy.addr, M.ParseSocksaddr("0.0.0.0:0"))
	defer control.Close()
	proxy.cancel()
	select {
	case <-proxy.done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not finish after context cancellation")
	}
	for _, conn := range []net.Conn{incomplete, active, control} {
		var b [1]byte
		_, err := conn.Read(b[:])
		if err == nil || isTimeout(err) {
			t.Fatalf("connection was not closed by shutdown: %v", err)
		}
	}
}

func TestRejectsNonLoopbackListener(t *testing.T) {
	ln := &fakeListener{addr: &net.TCPAddr{IP: net.IPv4zero}}
	if err := Serve(context.Background(), ln, N.SystemDialer, nil); err == nil {
		t.Fatal("wildcard listener accepted")
	}
	if !ln.closed {
		t.Fatal("rejected listener was not closed")
	}
}

func FuzzDecodeDatagram(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 'x'})
	f.Add([]byte{0, 0, 1, 3, 0})
	f.Add([]byte{0, 0, 0, 4})
	f.Fuzz(func(t *testing.T, input []byte) {
		destination, payload, err := decodeDatagram(input)
		if err == nil {
			if !destination.IsValid() || destination.Port == 0 || len(payload) > len(input) {
				t.Fatal("decoder accepted an invalid destination")
			}
		}
	})
}

type runningProxy struct {
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func startProxy(t *testing.T, dialer N.Dialer) *runningProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	proxy := &runningProxy{addr: ln.Addr().String(), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(proxy.done)
		proxy.err = Serve(ctx, ln, dialer, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-proxy.done:
			if proxy.err != nil {
				t.Errorf("Serve returned: %v", proxy.err)
			}
		case <-time.After(3 * time.Second):
			t.Error("SOCKS server failed to stop")
		}
	})
	return proxy
}

func dialProxy(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func greet(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		t.Fatal(err)
	}
	if response != [2]byte{5, 0} {
		t.Fatalf("greeting response = %v", response)
	}
}

func socksRequest(t *testing.T, proxy string, command byte, destination M.Socksaddr) net.Conn {
	t.Helper()
	conn := dialProxy(t, proxy)
	greet(t, conn)
	if err := socks5.WriteRequest(conn, socks5.Request{Command: command, Destination: destination}); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	response, err := socks5.ReadResponse(varbin.StubReader(conn))
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if response.ReplyCode != 0 {
		_ = conn.Close()
		t.Fatalf("SOCKS request failed: %d", response.ReplyCode)
	}
	return conn
}

func udpAssociation(t *testing.T, proxy string, requested M.Socksaddr) (net.Conn, *net.UDPAddr) {
	t.Helper()
	conn := dialProxy(t, proxy)
	greet(t, conn)
	if err := socks5.WriteRequest(conn, socks5.Request{Command: socks5.CommandUDPAssociate, Destination: requested}); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	response, err := socks5.ReadResponse(varbin.StubReader(conn))
	if err != nil || response.ReplyCode != 0 {
		_ = conn.Close()
		t.Fatalf("UDP ASSOCIATE: response=%+v, error=%v", response, err)
	}
	return conn, response.Bind.UDPAddr()
}

func makeDatagram(t *testing.T, destination M.Socksaddr, payload string) []byte {
	t.Helper()
	var packet bytes.Buffer
	_, _ = packet.Write([]byte{0, 0, 0})
	if err := M.SocksaddrSerializer.WriteAddrPort(&packet, destination); err != nil {
		t.Fatal(err)
	}
	_, _ = packet.WriteString(payload)
	return packet.Bytes()
}

func roundTripUDP(t *testing.T, conn *net.UDPConn, relay *net.UDPAddr, destination M.Socksaddr, payload, want string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.WriteToUDP(makeDatagram(t, destination, payload), relay); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 2000)
	n, _, err := conn.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if n < 4 || !bytes.Equal(buffer[:3], []byte{0, 0, 0}) {
		t.Fatalf("invalid UDP response: %v", buffer[:n])
	}
	reader := bytes.NewReader(buffer[3:n])
	source, err := M.SocksaddrSerializer.ReadAddrPort(reader)
	if err != nil {
		t.Fatal(err)
	}
	if source.Port != destination.Port {
		t.Fatalf("reply source port = %d, want %d", source.Port, destination.Port)
	}
	data, _ := io.ReadAll(reader)
	if string(data) != want {
		t.Fatalf("UDP payload = %q, want %q", data, want)
	}
}

func startTCPBackend(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var active sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer active.Wait()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			active.Add(1)
			go func() {
				defer active.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				handler(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("TCP backend did not stop")
		}
	})
	return ln.Addr().String()
}

func startUDPBackend(t *testing.T, prefix string) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 65535)
		for {
			n, peer, err := conn.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(append([]byte(prefix), buffer[:n]...), peer)
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return conn.LocalAddr().String()
}

type resolvingDialer struct {
	N.DefaultDialer
}

type failedDialer struct {
	N.DefaultDialer
}

func (d *failedDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, syscall.ECONNREFUSED
}

func (d *resolvingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.DefaultDialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return resolvingPacketConn{PacketConn: conn}, nil
}

type resolvingPacketConn struct {
	net.PacketConn
}

func (c resolvingPacketConn) WriteTo(payload []byte, address net.Addr) (int, error) {
	if _, ok := address.(M.Socksaddr); ok {
		resolved, err := net.ResolveUDPAddr("udp4", address.String())
		if err != nil {
			return 0, err
		}
		address = resolved
	}
	return c.PacketConn.WriteTo(payload, address)
}

type closingDialer struct {
	N.DefaultDialer
	closed chan struct{}
}

func (d *closingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.DefaultDialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &closingPacketConn{PacketConn: conn, closed: d.closed}, nil
}

type closingPacketConn struct {
	net.PacketConn
	closed chan struct{}
	once   sync.Once
}

func (c *closingPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

type fakeListener struct {
	addr   net.Addr
	closed bool
}

func (l *fakeListener) Accept() (net.Conn, error) { return nil, errors.New("unexpected Accept") }
func (l *fakeListener) Addr() net.Addr            { return l.addr }
func (l *fakeListener) Close() error              { l.closed = true; return nil }

func isTimeout(err error) bool {
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}
