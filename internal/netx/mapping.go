package netx

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Mapping replaces only a virtual address, preserving every TCP/UDP port.
// Only=true rejects destinations outside that virtual address.
type Mapping struct {
	Virtual netip.Addr
	Target  netip.Addr
	Only    bool
}

func (m Mapping) translate(dest M.Socksaddr) (M.Socksaddr, error) {
	if m.Virtual.IsValid() && dest.Addr.Unmap() == m.Virtual.Unmap() {
		return M.Socksaddr{Addr: m.Target, Port: dest.Port}, nil
	}
	if m.Only {
		return M.Socksaddr{}, fmt.Errorf("destination is outside the assigned virtual address")
	}
	return dest, nil
}

// Direct resolves and dials targets, optionally translating a virtual address.
type Direct struct{ Mapping }

func (d *Direct) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	mapped, err := d.translate(dest)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, network, mapped.String())
}

func (d *Direct) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	return NewPacketRouter(ctx, func(dest M.Socksaddr) (N.Dialer, string, error) {
		if _, err := d.translate(dest); err != nil {
			return nil, "", err
		}
		if d.Virtual.IsValid() && dest.Addr.Unmap() == d.Virtual.Unmap() {
			return rawPacketDialer{Mapping: d.Mapping}, "mapped", nil
		}
		// Keep separate sockets for literal and mapped destinations. Otherwise
		// replies from 127.0.0.1:P cannot distinguish alias:P from literal:P.
		return rawPacketDialer{}, "direct", nil
	}), nil
}

type rawPacketDialer struct{ Mapping }

func (d rawPacketDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	return (&Direct{Mapping: d.Mapping}).DialContext(ctx, network, dest)
}

func (d rawPacketDialer) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "")
	if err != nil {
		return nil, err
	}
	return &mappedPacket{PacketConn: conn, mapping: d.Mapping, ctx: context.WithoutCancel(ctx)}, nil
}

type mappedPacket struct {
	net.PacketConn
	mapping Mapping
	ctx     context.Context
}

func (c *mappedPacket) WriteTo(p []byte, addr net.Addr) (int, error) {
	dest, err := c.mapping.translate(M.SocksaddrFromNet(addr))
	if err != nil {
		return 0, err
	}
	if dest.IsFqdn() {
		ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
		defer cancel()
		addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", dest.Fqdn)
		if err != nil {
			return 0, err
		}
		if len(addresses) == 0 {
			return 0, fmt.Errorf("empty DNS answer")
		}
		dest.Addr = addresses[0]
		dest.Fqdn = ""
	}
	return c.PacketConn.WriteTo(p, dest.UDPAddr())
}

func (c *mappedPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	dest := M.SocksaddrFromNet(addr)
	if c.mapping.Virtual.IsValid() && dest.Addr.Unmap() == c.mapping.Target.Unmap() {
		addr = &net.UDPAddr{IP: c.mapping.Virtual.AsSlice(), Port: int(dest.Port)}
	}
	return n, addr, nil
}

var _ N.Dialer = (*Direct)(nil)
