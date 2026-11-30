// Package socks provides a loopback-only, unauthenticated SOCKS5 listener.
// Destinations are passed to the supplied dialer without local DNS resolution.
package socks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"crow/internal/netx"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

const (
	handshakeTimeout = 10 * time.Second
	udpIdleTimeout   = 2 * time.Minute
	maxDatagram      = 65507
)

// Serve owns ln and closes it, along with active connections, when ctx is
// canceled or the accept loop fails. Only TCP listeners bound to a loopback
// address are accepted: this service deliberately has no authentication.
//
// CONNECT and UDP ASSOCIATE are supported. BIND and fragmented UDP datagrams
// are unsupported. Each UDP association is tied to its TCP control connection,
// peer IP, and either the requested UDP source port or the first valid datagram.
func Serve(ctx context.Context, ln net.Listener, dialer N.Dialer, log *slog.Logger) error {
	if ln == nil {
		return errors.New("SOCKS listener is nil")
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return errors.New("unauthenticated SOCKS listener must bind to a loopback IP")
	}
	if dialer == nil {
		return errors.New("SOCKS dialer is nil")
	}
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopListener := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopListener()
	var active sync.WaitGroup
	defer func() {
		cancel()
		active.Wait()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept SOCKS connection: %w", err)
		}
		active.Add(1)
		go func() {
			defer active.Done()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			if err := serveConn(ctx, conn, dialer); err != nil && ctx.Err() == nil &&
				!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				log.Debug("SOCKS connection ended", "error", err)
			}
		}()
	}
}

func serveConn(ctx context.Context, conn net.Conn, dialer N.Dialer) error {
	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	if err := negotiate(conn); err != nil {
		return err
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != socks5.Version || header[2] != 0 {
		_ = reply(conn, socks5.ReplyCodeFailure, nil)
		return errors.New("invalid SOCKS request header")
	}
	destination, err := readAddress(conn, header[3])
	if err != nil {
		code := byte(socks5.ReplyCodeFailure)
		if errors.Is(err, errAddressType) {
			code = socks5.ReplyCodeAddressTypeUnsupported
		}
		_ = reply(conn, code, nil)
		return err
	}
	switch header[1] {
	case socks5.CommandConnect:
		if destination.Port == 0 {
			_ = reply(conn, socks5.ReplyCodeFailure, nil)
			return errors.New("SOCKS CONNECT destination port is zero")
		}
		return connect(ctx, conn, destination, dialer)
	case socks5.CommandUDPAssociate:
		return associate(ctx, conn, destination, dialer)
	default:
		_ = reply(conn, socks5.ReplyCodeUnsupported, nil)
		return errors.New("unsupported SOCKS command")
	}
}

func negotiate(conn net.Conn) error {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != socks5.Version || header[1] == 0 {
		return errors.New("invalid SOCKS greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	for _, method := range methods {
		if method == socks5.AuthTypeNotRequired {
			_, err := conn.Write([]byte{socks5.Version, socks5.AuthTypeNotRequired})
			return err
		}
	}
	_, err := conn.Write([]byte{socks5.Version, socks5.AuthTypeNoAcceptedMethods})
	if err != nil {
		return err
	}
	return errors.New("SOCKS client did not offer no-authentication method")
}

func reply(conn net.Conn, code byte, bind net.Addr) error {
	return socks5.WriteResponse(conn, socks5.Response{
		ReplyCode: code,
		Bind:      M.SocksaddrFromNet(bind).Unwrap(),
	})
}

func connect(ctx context.Context, conn net.Conn, destination M.Socksaddr, dialer N.Dialer) error {
	dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	outbound, err := dialer.DialContext(dialCtx, N.NetworkTCP, destination)
	cancel()
	if err != nil {
		_ = reply(conn, socks5.ReplyCodeForError(err), nil)
		return fmt.Errorf("dial SOCKS destination: %w", err)
	}
	defer outbound.Close()
	if err := reply(conn, socks5.ReplyCodeSuccess, outbound.LocalAddr()); err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	return netx.Relay(ctx, conn, outbound)
}

func associate(ctx context.Context, control net.Conn, requested M.Socksaddr, dialer N.Dialer) error {
	tcpPeer, peerOK := control.RemoteAddr().(*net.TCPAddr)
	tcpLocal, localOK := control.LocalAddr().(*net.TCPAddr)
	if !peerOK || !localOK {
		_ = reply(control, socks5.ReplyCodeFailure, nil)
		return errors.New("UDP association requires a TCP control connection")
	}
	peerIP, _ := netip.AddrFromSlice(tcpPeer.IP)
	peerIP = peerIP.Unmap()
	if requested.Fqdn != "" || (requested.Addr.IsValid() &&
		!requested.Addr.IsUnspecified() && requested.Addr.Unmap() != peerIP) {
		_ = reply(control, socks5.ReplyCodeNotAllowed, nil)
		return errors.New("UDP association source must match its TCP peer")
	}
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: tcpLocal.IP})
	if err != nil {
		_ = reply(control, socks5.ReplyCodeFailure, nil)
		return err
	}
	defer local.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dialCtx, cancelDial := context.WithTimeout(ctx, handshakeTimeout)
	outbound, err := dialer.ListenPacket(dialCtx, M.Socksaddr{})
	cancelDial()
	if err != nil {
		_ = reply(control, socks5.ReplyCodeForError(err), nil)
		return fmt.Errorf("open SOCKS UDP association: %w", err)
	}
	defer outbound.Close()
	if err := reply(control, socks5.ReplyCodeSuccess, local.LocalAddr()); err != nil {
		return err
	}
	if err := control.SetDeadline(time.Time{}); err != nil {
		return err
	}
	_ = local.SetReadDeadline(time.Now().Add(udpIdleTimeout))
	stop := context.AfterFunc(ctx, func() {
		_ = control.Close()
		_ = local.Close()
		_ = outbound.Close()
	})
	defer stop()

	var sourceMu sync.RWMutex
	var source *net.UDPAddr
	results := make(chan error, 3)
	go func() {
		// RFC 1928 associates UDP lifetime with this connection. Any unexpected
		// control payload also terminates it, rather than being silently accepted.
		var b [1]byte
		_, err := control.Read(b[:])
		results <- err
	}()
	go func() {
		buffer := make([]byte, maxDatagram+1)
		for {
			n, sender, err := local.ReadFromUDP(buffer)
			if err != nil {
				results <- err
				return
			}
			senderIP, _ := netip.AddrFromSlice(sender.IP)
			if senderIP.Unmap() != peerIP || n > maxDatagram ||
				(requested.Port != 0 && uint16(sender.Port) != requested.Port) {
				continue
			}
			sourceMu.RLock()
			matches := source == nil || source.Port == sender.Port
			sourceMu.RUnlock()
			if !matches {
				continue
			}
			destination, payload, err := decodeDatagram(buffer[:n])
			if err != nil {
				continue // SOCKS5 fragments and malformed datagrams are discarded.
			}
			sourceMu.Lock()
			if source == nil {
				source = sender
			}
			sourceMu.Unlock()
			_ = local.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			var target net.Addr = destination
			if destination.IsIP() {
				target = destination.UDPAddr()
			}
			if _, err := outbound.WriteTo(payload, target); err != nil {
				results <- err
				return
			}
		}
	}()
	go func() {
		buffer := make([]byte, maxDatagram)
		for {
			n, remote, err := outbound.ReadFrom(buffer)
			if err != nil {
				results <- err
				return
			}
			sourceMu.RLock()
			target := source
			sourceMu.RUnlock()
			if target == nil {
				continue
			}
			packet, err := encodeDatagram(M.SocksaddrFromNet(remote).Unwrap(), buffer[:n])
			if err != nil {
				continue
			}
			if _, err := local.WriteToUDP(packet, target); err != nil {
				results <- err
				return
			}
			_ = local.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		}
	}()
	err = <-results
	wasCanceled := ctx.Err() != nil
	cancel()
	// Explicit close makes shutdown independent of AfterFunc scheduling.
	_ = control.Close()
	_ = local.Close()
	_ = outbound.Close()
	<-results
	<-results
	if wasCanceled || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
