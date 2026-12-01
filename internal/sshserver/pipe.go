package sshserver

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/pipe"
)

// SSH identification is sent before receiving peer identification. A buffered
// write side gives in-memory pipes the same bounded socket-buffer behavior.
type queuedConn struct {
	net.Conn
	writeMu  sync.Mutex
	queue    chan []byte
	done     chan struct{}
	once     sync.Once
	deadline pipe.Deadline
}

func memoryPipe() (net.Conn, net.Conn) {
	a, b := net.Pipe()
	return a, newQueuedConn(b)
}

func newQueuedConn(conn net.Conn) *queuedConn {
	c := &queuedConn{Conn: conn, queue: make(chan []byte, 2), done: make(chan struct{}), deadline: pipe.MakeDeadline()}
	go func() {
		defer c.Close()
		for {
			select {
			case <-c.done:
				return
			case payload := <-c.queue:
				if _, err := conn.Write(payload); err != nil {
					return
				}
			}
		}
	}()
	return c
}

func (c *queuedConn) Write(payload []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for len(payload) > 0 {
		select {
		case <-c.done:
			return written, net.ErrClosed
		case <-c.deadline.Wait():
			return written, os.ErrDeadlineExceeded
		default:
		}
		size := min(len(payload), 32<<10)
		chunk := append([]byte(nil), payload[:size]...)
		select {
		case <-c.done:
			return written, net.ErrClosed
		case <-c.deadline.Wait():
			return written, os.ErrDeadlineExceeded
		case c.queue <- chunk:
			written += size
			payload = payload[size:]
		}
	}
	return written, nil
}

func (c *queuedConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.Conn.Close()
		c.deadline.Set(time.Time{})
	})
	return nil
}

func (c *queuedConn) SetWriteDeadline(deadline time.Time) error {
	c.deadline.Set(deadline)
	return c.Conn.SetWriteDeadline(deadline)
}

func (c *queuedConn) SetDeadline(deadline time.Time) error {
	c.deadline.Set(deadline)
	return c.Conn.SetDeadline(deadline)
}
