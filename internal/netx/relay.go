package netx

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Relay preserves TCP half-close: a request EOF must not discard the response.
func Relay(ctx context.Context, left, right net.Conn) error {
	stop := context.AfterFunc(ctx, func() { left.Close(); right.Close() })
	defer stop()
	defer left.Close()
	defer right.Close()
	done := make(chan error, 2)
	copyOne := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			// Wrappers that cannot express half-close must still unblock peers.
			_ = dst.Close()
		}
		done <- err
	}
	go copyOne(left, right)
	go copyOne(right, left)
	first := <-done
	if first != nil {
		left.Close()
		right.Close()
	}
	second := <-done
	return errors.Join(first, second)
}

// Handler forwards both stream and packet sessions through an arbitrary Dialer.
type Handler struct {
	dialer N.Dialer
	log    *slog.Logger
}

func NewHandler(dialer N.Dialer, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	return &Handler{dialer: dialer, log: log}
}

func (h *Handler) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		out, err := h.dialer.DialContext(dialCtx, "tcp", destination)
		cancel()
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		if err = N.ReportConnHandshakeSuccess(conn, out); err != nil {
			out.Close()
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		// sing-mux emits its success response lazily on Write. Flush that
		// response now so callers can observe connect failure before SOCKS OK.
		if _, err = conn.Write(nil); err != nil {
			out.Close()
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		err = Relay(ctx, conn, out)
		if onClose != nil {
			onClose(err)
		}
	}()
}

func (h *Handler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		out, err := h.dialer.ListenPacket(ctx, destination)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		if err = N.ReportPacketConnHandshakeSuccess(conn, out); err != nil {
			out.Close()
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		err = bufio.CopyPacketConn(ctx, conn, bufio.NewPacketConn(out))
		conn.Close()
		out.Close()
		if onClose != nil {
			onClose(err)
		}
	}()
}
