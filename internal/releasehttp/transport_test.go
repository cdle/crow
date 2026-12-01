package releasehttp

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPSUsesHTTP1AndValidatesCertificates(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			t.Errorf("release request negotiated %s", r.Proto)
		}
		_, _ = io.WriteString(w, "release")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	transport := Transport().(*http.Transport)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	if response, err := client.Get(server.URL); err == nil {
		response.Body.Close()
		t.Fatal("release transport accepted an untrusted TLS certificate")
	}

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = new(tls.Config)
	}
	transport.TLSClientConfig.RootCAs = roots
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "release" || response.ProtoMajor != 1 {
		t.Fatalf("HTTPS release response: protocol=%s body=%q error=%v", response.Proto, body, err)
	}
}

// Cloning the default transport can initialize HTTP/2 and copy its ALPN list.
// Restricting Protocols alone then sends HTTP/1.1 over an h2 TLS connection.
func TestTransportClearsInheritedHTTP2ALPN(t *testing.T) {
	original := http.DefaultTransport
	base := original.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	http.DefaultTransport = base
	t.Cleanup(func() { http.DefaultTransport = original; base.CloseIdleConnections() })

	transport := Transport().(*http.Transport)
	defer transport.CloseIdleConnections()
	if protocols := transport.TLSClientConfig.NextProtos; len(protocols) != 1 || protocols[0] != "http/1.1" {
		t.Fatalf("release TLS advertised protocols: %v", protocols)
	}
	if protocols := base.TLSClientConfig.NextProtos; len(protocols) != 2 || protocols[0] != "h2" {
		t.Fatalf("source transport was modified: %v", protocols)
	}
}
