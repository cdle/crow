//go:build linux && with_gvisor

package tun

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	ST "github.com/sagernet/sing-tun"
)

const (
	echoConcurrent = 64
	echoPerSecond  = 64
	echoTimeout    = 3 * time.Second
)

// echoTun wraps the native gVisor endpoint, rather than Read, so Linux batch
// reads and offload metadata continue to follow the library's native path.
type echoTun struct {
	ST.GVisorTun
	options  Options
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	closed   bool
	inflight int
	tokens   float64
	last     time.Time
	workers  sync.WaitGroup
	writeMu  sync.Mutex // NativeTun.WritePacket reuses its iovec storage.
}

func withEcho(ctx context.Context, native ST.Tun, options Options) ST.Tun {
	if options.Echo == nil {
		return native
	}
	gvisor, ok := native.(ST.GVisorTun)
	if !ok {
		return native // The caller's stack constructor reports unsupported TUNs.
	}
	ctx, cancel := context.WithCancel(ctx)
	return &echoTun{GVisorTun: gvisor, options: options, ctx: ctx, cancel: cancel, tokens: echoPerSecond, last: time.Now()}
}

func (tun *echoTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	endpoint, options, err := tun.GVisorTun.NewEndpoint()
	if err != nil {
		return nil, options, err
	}
	return &echoEndpoint{LinkEndpoint: endpoint, tun: tun}, options, nil
}

func (tun *echoTun) WritePacket(packet *stack.PacketBuffer) (int, error) {
	tun.writeMu.Lock()
	defer tun.writeMu.Unlock()
	return tun.GVisorTun.WritePacket(packet)
}

func (tun *echoTun) Close() error {
	tun.mu.Lock()
	tun.closed = true
	tun.cancel()
	tun.mu.Unlock()
	tun.workers.Wait()
	return tun.GVisorTun.Close()
}

func (tun *echoTun) probe(request *echoRequest) {
	tun.mu.Lock()
	now := time.Now()
	tun.tokens += now.Sub(tun.last).Seconds() * echoPerSecond
	if tun.tokens > echoPerSecond {
		tun.tokens = echoPerSecond
	}
	tun.last = now
	if tun.closed || tun.ctx.Err() != nil || tun.inflight >= echoConcurrent || tun.tokens < 1 {
		tun.mu.Unlock()
		return
	}
	tun.tokens--
	tun.inflight++
	tun.workers.Add(1)
	tun.mu.Unlock()
	go func() {
		defer func() {
			tun.mu.Lock()
			tun.inflight--
			tun.mu.Unlock()
			tun.workers.Done()
		}()
		ctx, cancel := context.WithTimeout(tun.ctx, echoTimeout)
		defer cancel()
		body, err := tun.options.Echo(ctx, request.destination, append([]byte(nil), request.body...))
		if err != nil || ctx.Err() != nil || !bytes.Equal(body, request.body) {
			return
		}
		reply := request.reply()
		packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(reply)})
		defer packet.DecRef()
		packet.NetworkProtocolNumber = header.IPv4ProtocolNumber
		if request.source.Is6() {
			packet.NetworkProtocolNumber = header.IPv6ProtocolNumber
		}
		_, _ = tun.WritePacket(packet)
	}()
}

type echoEndpoint struct {
	stack.LinkEndpoint
	tun *echoTun
}

func (endpoint *echoEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher == nil {
		endpoint.LinkEndpoint.Attach(nil)
		return
	}
	endpoint.LinkEndpoint.Attach(&echoDispatcher{NetworkDispatcher: dispatcher, tun: endpoint.tun})
}

type echoDispatcher struct {
	stack.NetworkDispatcher
	tun *echoTun
}

func (dispatcher *echoDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, packet *stack.PacketBuffer) {
	if protocol == header.IPv4ProtocolNumber || protocol == header.IPv6ProtocolNumber {
		if data, ok := packet.Data().PullUp(packet.Data().Size()); ok {
			if request, consumed := parseEcho(data, dispatcher.tun.options); consumed {
				if request != nil {
					dispatcher.tun.probe(request)
				}
				return
			}
		}
	}
	dispatcher.NetworkDispatcher.DeliverNetworkPacket(protocol, packet)
}
