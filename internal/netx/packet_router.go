package netx

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// PacketRoute selects a dialer and a stable pool key for a UDP destination.
type PacketRoute func(M.Socksaddr) (N.Dialer, string, error)

type packetResult struct {
	data []byte
	addr net.Addr
	err  error
}

// PacketRouter permits one SOCKS UDP association to reach multiple peers.
type PacketRouter struct {
	ctx       context.Context
	cancel    context.CancelFunc
	route     PacketRoute
	mu        sync.Mutex
	conns     map[string]net.PacketConn
	results   chan packetResult
	rd, wd    time.Time
	changed   chan struct{}
	closeOnce sync.Once
}

func NewPacketRouter(ctx context.Context, route PacketRoute) *PacketRouter {
	// As with net.Dialer, ctx controls establishment, not the lifetime of a
	// returned socket. Callers commonly cancel a dial timeout immediately.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	p := &PacketRouter{ctx: ctx, cancel: cancel, route: route,
		conns: make(map[string]net.PacketConn), results: make(chan packetResult, 32),
		changed: make(chan struct{})}
	context.AfterFunc(ctx, func() { p.Close() })
	return p
}

func (p *PacketRouter) WriteTo(data []byte, addr net.Addr) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, net.ErrClosed
	}
	dest := M.SocksaddrFromNet(addr)
	dialer, key, err := p.route(dest)
	if err != nil {
		return 0, err
	}
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return 0, net.ErrClosed
	}
	conn := p.conns[key]
	if conn == nil {
		conn, err = dialer.ListenPacket(p.ctx, dest)
		if err != nil {
			p.mu.Unlock()
			return 0, err
		}
		p.conns[key] = conn
		go p.receive(conn)
	}
	deadline := p.wd
	p.mu.Unlock()
	if !deadline.IsZero() && time.Now().After(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	_ = conn.SetWriteDeadline(deadline)
	return conn.WriteTo(data, addr)
}

func (p *PacketRouter) receive(conn net.PacketConn) {
	buffer := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buffer)
		result := packetResult{addr: addr, err: err}
		if n > 0 {
			result.data = append([]byte(nil), buffer[:n]...)
		}
		select {
		case p.results <- result:
		case <-p.ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func (p *PacketRouter) ReadFrom(buffer []byte) (int, net.Addr, error) {
	for {
		p.mu.Lock()
		deadline, changed := p.rd, p.changed
		p.mu.Unlock()
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			if time.Now().After(deadline) {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		select {
		case result := <-p.results:
			if timer != nil {
				timer.Stop()
			}
			return copy(buffer, result.data), result.addr, result.err
		case <-p.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (p *PacketRouter) Close() error {
	p.closeOnce.Do(func() {
		p.cancel()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, conn := range p.conns {
			conn.Close()
		}
	})
	return nil
}

func (p *PacketRouter) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }
func (p *PacketRouter) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rd, p.wd = t, t
	close(p.changed)
	p.changed = make(chan struct{})
	return nil
}
func (p *PacketRouter) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rd = t
	close(p.changed)
	p.changed = make(chan struct{})
	return nil
}
func (p *PacketRouter) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wd = t
	return nil
}
