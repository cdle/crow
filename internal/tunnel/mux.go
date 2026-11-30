package tunnel

import (
	"context"
	"errors"
	"net"

	mux "github.com/sagernet/sing-mux"
	M "github.com/sagernet/sing/common/metadata"
)

// muxDialer eagerly writes the sing-mux stream preamble. Upstream deliberately
// writes it lazily; a transparent proxy must also support server-first SSH/SMTP.
type muxDialer struct{ client *mux.Client }

func (d muxDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	conn, err := d.client.DialContext(ctx, network, dest)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	_, err = conn.Write(nil)
	// After flushing the upstream request, read the actual mux status from
	// its raw stream. Returning that stream avoids reading the status twice.
	// This adapter is intentionally tested against the pinned sing-mux API.
	var stream net.Conn
	if err == nil {
		upstream, ok := conn.(interface{ Upstream() any })
		if !ok {
			err = errors.New("sing-mux connection has no upstream stream")
		} else {
			stream, ok = upstream.Upstream().(net.Conn)
			if !ok {
				err = errors.New("sing-mux upstream is not a connection")
			}
		}
	}
	if err == nil && network == "tcp" {
		response, readErr := mux.ReadStreamResponse(stream)
		err = readErr
		if err == nil && response.Status != 0 {
			err = errors.New("remote connect failed: " + response.Message)
		}
	}
	stopped := stop()
	if err != nil || !stopped {
		conn.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	if network == "tcp" {
		return &establishedConn{Conn: stream, destination: dest}, nil
	}
	return conn, nil
}

type establishedConn struct {
	net.Conn
	destination M.Socksaddr
}

func (c *establishedConn) RemoteAddr() net.Addr { return c.destination.TCPAddr() }
func (c *establishedConn) CloseWrite() error {
	if closer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return c.Conn.Close()
}

func (d muxDialer) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	if !dest.IsValid() {
		// SOCKS UDP associations have no initial target. Supply the conventional
		// mux sentinel so upstream sizes its request buffer for a real address.
		dest = mux.Destination
	}
	conn, err := d.client.ListenPacket(ctx, dest)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	// The upstream first zero-length WriteTo emits only the request header.
	// Perform it here so a user's actual first empty datagram is preserved.
	_, err = conn.WriteTo(nil, mux.Destination)
	stopped := stop()
	if err != nil || !stopped {
		conn.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return conn, nil
}
