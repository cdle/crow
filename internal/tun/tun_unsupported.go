//go:build !linux || !with_gvisor

package tun

import (
	"context"
	"io"
)

func start(context.Context, Options) (io.Closer, error) {
	return nil, ErrUnsupported
}
