// Package tunnel implements the authenticated forward and reverse h2mux carriers.
package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"crow/internal/wire"

	M "github.com/sagernet/sing/common/metadata"
)

type Stats struct {
	ForwardTransports uint64
	ReverseTransports uint64
	Rejected          uint64
}

type counters struct {
	forward atomic.Uint64
	reverse atomic.Uint64
	reject  atomic.Uint64
}

func (s *counters) snapshot() Stats {
	return Stats{s.forward.Load(), s.reverse.Load(), s.reject.Load()}
}

type trackedConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func track(conn net.Conn) *trackedConn { return &trackedConn{Conn: conn, done: make(chan struct{})} }

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.done)
		err = c.Conn.Close()
	})
	return err
}
func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.Close()
	}
	return n, err
}
func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.Close()
	}
	return n, err
}

type carrierDialer struct {
	server  string
	uuid    wire.UUID
	tls     *tls.Config
	stats   *counters
	joinKey string
}

func (d *carrierDialer) dial(ctx context.Context, dest M.Socksaddr) (net.Conn, error) {
	if d.joinKey != "" {
		// Registration is separate from data carriers; the VLESS + sing-mux
		// data framing stays unchanged. Re-enrollment is idempotent and also
		// handles B restarting or moving to another virtual network.
		conn, err := d.exchange(ctx, M.Socksaddr{Fqdn: wire.JoinHost, Port: wire.JoinPort}, true)
		if err != nil {
			return nil, err
		}
		conn.Close()
	}
	return d.exchange(ctx, dest, false)
}

func (d *carrierDialer) exchange(ctx context.Context, dest M.Socksaddr, join bool) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{KeepAlive: 15 * time.Second}).DialContext(dialCtx, "tcp", d.server)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	raw := conn
	stop := context.AfterFunc(dialCtx, func() { raw.Close() })
	defer stop()
	if deadline, has := dialCtx.Deadline(); has {
		_ = conn.SetDeadline(deadline)
	}
	if d.tls != nil {
		secured := tls.Client(conn, d.tls)
		if err = secured.HandshakeContext(dialCtx); err != nil {
			return nil, err
		}
		conn = secured
	}
	if err = wire.WriteRequest(conn, wire.Request{UUID: d.uuid, Destination: dest}); err != nil {
		return nil, err
	}
	if join {
		if err = wire.WriteJoin(conn, d.joinKey); err != nil {
			return nil, err
		}
	}
	if err = wire.ReadResponse(conn); err != nil {
		return nil, err
	}
	if join {
		if _, err = wire.ReadRegistration(conn); err != nil {
			return nil, err
		}
	}
	if err = dialCtx.Err(); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

func (d *carrierDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("VLESS carrier must be TCP")
	}
	conn, err := d.dial(ctx, destination)
	if err == nil {
		d.stats.forward.Add(1)
	}
	return conn, err
}
func (d *carrierDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("UDP must travel in an h2mux substream")
}

type reverseDialer struct {
	ctx   context.Context
	queue chan *trackedConn
	mu    sync.Mutex
}

func (d *reverseDialer) enqueue(conn *trackedConn) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for {
		select {
		case <-d.ctx.Done():
			return net.ErrClosed
		default:
		}
		select {
		case d.queue <- conn:
			return nil
		default:
		}
		// Retire disconnected registrations even if no reverse business
		// request has arrived to drain the queue since A restarted.
		select {
		case oldest := <-d.queue:
			select {
			case <-oldest.done:
				continue
			default:
				d.queue <- oldest
				return errors.New("reverse pool is full")
			}
		default:
		}
	}
}

type firstRead struct {
	value byte
	n     int
	err   error
}

// A queued reverse carrier otherwise has no reader until B opens its first
// stream. Prefetch one byte to observe A disconnecting, then replay that byte
// to the HTTP/2 client without competing with its reader.
type prefetchedConn struct {
	net.Conn
	first chan firstRead
	ready bool
}

func prefetch(conn net.Conn) *prefetchedConn {
	wrapped := &prefetchedConn{Conn: conn, first: make(chan firstRead, 1)}
	go func() {
		var one [1]byte
		n, err := conn.Read(one[:])
		wrapped.first <- firstRead{value: one[0], n: n, err: err}
		if err != nil {
			conn.Close()
		}
	}()
	return wrapped
}

func (c *prefetchedConn) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	if !c.ready {
		result := <-c.first
		c.ready = true
		if result.n > 0 {
			buffer[0] = result.value
		}
		return result.n, result.err
	}
	return c.Conn.Read(buffer)
}

func (d *reverseDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	for {
		select {
		case conn := <-d.queue:
			select {
			case <-conn.done:
				continue
			default:
				return conn, nil
			}
		case <-d.ctx.Done():
			return nil, net.ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
func (d *reverseDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("reverse carrier must be TCP")
}
