package netx

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPMappingPreservesLiteralAndVirtualSources(t *testing.T) {
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 100)
		for {
			n, a, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], a)
		}
	}()
	d := Direct{Mapping: Mapping{Virtual: netip.MustParseAddr("10.203.0.1"), Target: netip.MustParseAddr("127.0.0.1")}}
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := d.ListenPacket(ctx, M.Socksaddr{})
	cancel() // Dial cancellation must not destroy a returned socket.
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	port := M.SocksaddrFromNet(echo.LocalAddr()).Port
	for _, ip := range []string{"127.0.0.1", "10.203.0.1", "127.0.0.1"} {
		dest := M.Socksaddr{Addr: netip.MustParseAddr(ip), Port: port}
		if _, err := conn.WriteTo([]byte("test"), dest.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		_, from, err := conn.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		if M.SocksaddrFromNet(from).Unwrap() != dest {
			t.Fatalf("source %v instead of %v", from, dest)
		}
	}
}

func TestMappingAllowsDomainWithoutVirtualIP(t *testing.T) {
	dest := M.ParseSocksaddr("example.org:53")
	got, err := (Mapping{}).translate(dest)
	if err != nil || got != dest {
		t.Fatalf("%v %v", got, err)
	}
}
