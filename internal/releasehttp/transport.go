// Package releasehttp supplies the HTTPS transport for GitHub release requests.
package releasehttp

import "net/http"

// Transport keeps release downloads on HTTP/1.1. Some network paths complete
// HTTP/2 TLS negotiation but then stall before returning response headers.
// This transport is separate from Crow's h2mux connections.
func Transport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		// Preserve an explicitly installed transport, including CLI test fixtures.
		return http.DefaultTransport
	}
	transport := base.Clone()
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	return transport
}
