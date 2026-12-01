// Package netx adapts network connections and logging for the tunnel and TUN.
package netx

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/sagernet/sing/common/logger"
)

type singLogger struct{ log *slog.Logger }

// Logger returns the context-aware logger expected by the sing libraries.
func Logger(log *slog.Logger) logger.ContextLogger {
	if log == nil {
		log = slog.Default()
	}
	return singLogger{log}
}

func (l singLogger) Trace(a ...any) { l.TraceContext(context.Background(), a...) }
func (l singLogger) Debug(a ...any) { l.DebugContext(context.Background(), a...) }
func (l singLogger) Info(a ...any)  { l.InfoContext(context.Background(), a...) }
func (l singLogger) Warn(a ...any)  { l.WarnContext(context.Background(), a...) }
func (l singLogger) Error(a ...any) { l.ErrorContext(context.Background(), a...) }
func (l singLogger) Fatal(a ...any) { l.FatalContext(context.Background(), a...) }
func (l singLogger) Panic(a ...any) { l.PanicContext(context.Background(), a...) }
func (l singLogger) TraceContext(c context.Context, a ...any) {
	l.log.DebugContext(c, fmt.Sprint(a...))
}
func (l singLogger) DebugContext(c context.Context, a ...any) {
	l.log.DebugContext(c, fmt.Sprint(a...))
}
func (l singLogger) InfoContext(c context.Context, a ...any) {
	// Per-stream library messages are verbose at normal operation.
	l.log.DebugContext(c, fmt.Sprint(a...))
}
func (l singLogger) WarnContext(c context.Context, a ...any) {
	l.log.WarnContext(c, fmt.Sprint(a...))
}
func (l singLogger) ErrorContext(c context.Context, a ...any) {
	l.log.DebugContext(c, fmt.Sprint(a...))
}
func (l singLogger) FatalContext(c context.Context, a ...any) {
	l.log.ErrorContext(c, fmt.Sprint(a...))
}
func (l singLogger) PanicContext(c context.Context, a ...any) {
	panic(fmt.Sprint(a...))
}
