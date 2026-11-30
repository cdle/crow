package releases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const goodDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func response(request *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request, ContentLength: int64(len(body))}
}
func metadata(version, goos, goarch string) release {
	name := "crow-" + goos + "-" + goarch + ".tar.gz"
	prefix := "https://github.com/cdle/crow/releases/download/" + version + "/"
	return release{TagName: version, Assets: []asset{{Name: name, URL: prefix + name, Digest: "sha256:" + goodDigest}, {Name: "SHA256SUMS", URL: prefix + "SHA256SUMS"}}}
}
func testResolver(t *testing.T, meta release, checksum string) (*Resolver, *atomic.Int32) {
	t.Helper()
	requests := new(atomic.Int32)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		if req.URL.Host == "api.github.com" {
			encoded, err := json.Marshal(meta)
			if err != nil {
				return nil, err
			}
			return response(req, 200, string(encoded)), nil
		}
		if req.URL.Host == "github.com" && strings.HasSuffix(req.URL.Path, "/SHA256SUMS") {
			return response(req, 200, checksum), nil
		}
		return nil, errors.New("unexpected URL: " + req.URL.String())
	})}
	r, err := newWithHTTPClient(client, defaultAPIBase)
	if err != nil {
		t.Fatal(err)
	}
	return r, requests
}

func TestResolveAndCache(t *testing.T) {
	r, requests := testResolver(t, metadata("v1.2.3", "linux", "amd64"), goodDigest+"  crow-linux-amd64.tar.gz\n")
	got, err := r.Resolve(context.Background(), "", "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "v1.2.3" || got.SHA256 != goodDigest || got.GOOS != "linux" || got.GOARCH != "amd64" || got.URL != "https://github.com/cdle/crow/releases/download/v1.2.3/crow-linux-amd64.tar.gz" {
		t.Fatalf("wrong asset: %+v", got)
	}
	again, err := r.Resolve(context.Background(), "", "linux", "amd64")
	if err != nil || again != got {
		t.Fatalf("cache: %+v %v", again, err)
	}
	if requests.Load() != 2 {
		t.Fatalf("cache made %d requests", requests.Load())
	}
}
func TestResolveRejectsUnsafeMetadata(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		mutate                func(*release)
		version, goos, goarch string
		sums                  string
	}{
		{name: "draft", mutate: func(r *release) { r.Draft = true }},
		{name: "latest prerelease", mutate: func(r *release) { r.Pre = true }},
		{name: "latest prerelease tag", mutate: func(r *release) { r.TagName = "v1.2.3-rc.1" }},
		{name: "invalid tag", mutate: func(r *release) { r.TagName = "../../main" }},
		{name: "tag mismatch", version: "v1.2.4"},
		{name: "missing platform", goos: "linux", goarch: "arm64"},
		{name: "missing sums", mutate: func(r *release) { r.Assets = r.Assets[:1] }},
		{name: "duplicate archive", mutate: func(r *release) { r.Assets = append(r.Assets, r.Assets[0]) }},
		{name: "duplicate sums", mutate: func(r *release) { r.Assets = append(r.Assets, r.Assets[1]) }},
		{name: "archive http", mutate: func(r *release) { r.Assets[0].URL = strings.Replace(r.Assets[0].URL, "https:", "http:", 1) }},
		{name: "archive different repo", mutate: func(r *release) {
			r.Assets[0].URL = strings.Replace(r.Assets[0].URL, "/cdle/crow/", "/attacker/crow/", 1)
		}},
		{name: "archive port", mutate: func(r *release) {
			r.Assets[0].URL = strings.Replace(r.Assets[0].URL, "github.com/", "github.com:8443/", 1)
		}},
		{name: "archive query", mutate: func(r *release) { r.Assets[0].URL += "?token=bad" }},
		{name: "archive empty query", mutate: func(r *release) { r.Assets[0].URL += "?" }},
		{name: "archive wrong tag", mutate: func(r *release) { r.Assets[0].URL = strings.Replace(r.Assets[0].URL, "v1.2.3", "v1.2.2", 1) }},
		{name: "sums external", mutate: func(r *release) { r.Assets[1].URL = "https://attacker.invalid/SHA256SUMS" }},
		{name: "sums encoded path", mutate: func(r *release) { r.Assets[1].URL = strings.Replace(r.Assets[1].URL, "SHA256SUMS", "%53HA256SUMS", 1) }},
		{name: "digest mismatch", mutate: func(r *release) { r.Assets[0].Digest = "sha256:" + strings.Repeat("f", 64) }},
		{name: "digest wrong algorithm", mutate: func(r *release) { r.Assets[0].Digest = "sha512:" + goodDigest }},
		{name: "malformed sums", sums: "corrupt  crow-linux-amd64.tar.gz"},
		{name: "duplicate checksum", sums: goodDigest + " crow-linux-amd64.tar.gz\n" + goodDigest + " crow-linux-amd64.tar.gz\n"},
		{name: "partial checksum name", sums: goodDigest + " crow-linux-amd64.tar.gz.evil"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := metadata("v1.2.3", "linux", "amd64")
			if tc.mutate != nil {
				tc.mutate(&meta)
			}
			goos, goarch := tc.goos, tc.goarch
			if goos == "" {
				goos = "linux"
			}
			if goarch == "" {
				goarch = "amd64"
			}
			sums := tc.sums
			if sums == "" {
				sums = goodDigest + " crow-linux-amd64.tar.gz\n"
			}
			r, _ := testResolver(t, meta, sums)
			if _, err := r.Resolve(context.Background(), tc.version, goos, goarch); err == nil {
				t.Fatal("unsafe release accepted")
			}
		})
	}
}
func TestExplicitPrereleaseAndBinaryChecksums(t *testing.T) {
	meta := metadata("v1.2.3-rc.1", "darwin", "arm64")
	meta.Pre = true
	meta.Assets[0].Digest = ""
	r, _ := testResolver(t, meta, strings.ToUpper(goodDigest)+" *crow-darwin-arm64.tar.gz\n")
	got, err := r.Resolve(context.Background(), "v1.2.3-rc.1", "darwin", "arm64")
	if err != nil || got.SHA256 != goodDigest {
		t.Fatalf("explicit prerelease: %+v %v", got, err)
	}
}
func TestResolveValidatesInputBeforeNetwork(t *testing.T) {
	r, n := testResolver(t, metadata("v1.2.3", "linux", "amd64"), goodDigest+" crow-linux-amd64.tar.gz\n")
	for _, tc := range [][3]string{{"main", "linux", "amd64"}, {"v1.2.3/path", "linux", "amd64"}, {"v1.2.3", "../linux", "amd64"}, {"v1.2.3", "linux", "amd64/extra"}} {
		if _, err := r.Resolve(context.Background(), tc[0], tc[1], tc[2]); err == nil {
			t.Fatal("unsafe input accepted")
		}
	}
	if n.Load() != 0 {
		t.Fatal("invalid input triggered network")
	}
}
func TestConcurrentResolveCoalescesAndWaiterCancellation(t *testing.T) {
	var n atomic.Int32
	entered := make(chan struct{})
	releaseRequest := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n.Add(1)
		if req.URL.Host == "api.github.com" {
			close(entered)
			select {
			case <-releaseRequest:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			encoded, _ := json.Marshal(metadata("v1.2.3", "linux", "amd64"))
			return response(req, 200, string(encoded)), nil
		}
		return response(req, 200, goodDigest+" crow-linux-amd64.tar.gz\n"), nil
	})}
	r, err := newWithHTTPClient(client, defaultAPIBase)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	wg.Add(1)
	go func() { defer wg.Done(); _, err := r.Resolve(context.Background(), "", "linux", "amd64"); errs <- err }()
	<-entered
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Resolve(canceled, "", "linux", "amd64"); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter cancellation: %v", err)
	}
	for i := 0; i < 7; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := r.Resolve(context.Background(), "", "linux", "amd64"); errs <- err }()
	}
	close(releaseRequest)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n.Load() != 2 {
		t.Fatalf("singleflight made %d requests", n.Load())
	}
}
func TestHTTPBoundsStatusAndJSON(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"api oversized", 200, strings.Repeat("x", maxMetadata+1)},
		{"server error", 503, "unavailable"},
		{"json malformed", 200, "{"},
		{"json extra", 200, `{"tag_name":"v1.2.3"} {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) { return response(req, tc.status, tc.body), nil })}
			r, _ := newWithHTTPClient(client, defaultAPIBase)
			if _, err := r.Resolve(context.Background(), "", "linux", "amd64"); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
	t.Run("GitHub extra fields", func(t *testing.T) {
		r, _ := testResolver(t, metadata("v1.2.3", "linux", "amd64"), goodDigest+" crow-linux-amd64.tar.gz\n")
		base := r.client.Transport
		r.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			resp, err := base.RoundTrip(req)
			if err != nil || req.URL.Host != "api.github.com" {
				return resp, err
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = []byte(strings.TrimSuffix(string(body), "}") + `,"extra_github_field":true}`)
			resp.Body = io.NopCloser(strings.NewReader(string(body)))
			resp.ContentLength = int64(len(body))
			return resp, nil
		})
		if _, err := r.Resolve(context.Background(), "", "linux", "amd64"); err != nil {
			t.Fatal(err)
		}
	})
}
func TestRedirectPolicy(t *testing.T) {
	for _, raw := range []string{"https://release-assets.githubusercontent.com/path?sig=value", "https://objects.githubusercontent.com/path?signature=123", "https://github.com/cdle/crow/releases/download/v1.2.3/SHA256SUMS"} {
		u, _ := url.Parse(raw)
		if err := checkRedirect(&http.Request{URL: u}, nil); err != nil {
			t.Fatalf("valid redirect %s: %v", raw, err)
		}
	}
	for _, raw := range []string{"http://objects.githubusercontent.com/path", "https://github.com.evil/path", "https://objects.githubusercontent.com:443/path", "https://credential@github.com/path", "https://attacker.invalid/path", "https://api.github.com/path?token=secret"} {
		u, _ := url.Parse(raw)
		if err := checkRedirect(&http.Request{URL: u}, nil); err == nil {
			t.Fatalf("unsafe redirect accepted: %s", raw)
		}
	}
	u, _ := url.Parse("https://github.com/path")
	if err := checkRedirect(&http.Request{URL: u}, make([]*http.Request, 5)); err == nil {
		t.Fatal("redirect loop accepted")
	}
}
func TestContextBounds(t *testing.T) {
	client := &http.Client{Timeout: time.Minute, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		deadline, ok := req.Context().Deadline()
		if !ok || time.Until(deadline) > 30*time.Second {
			t.Error("request lacks 30-second bound")
		}
		return nil, context.Canceled
	})}
	r, _ := newWithHTTPClient(client, defaultAPIBase)
	if r.client.Timeout > 30*time.Second || client.Timeout != time.Minute {
		t.Fatal("HTTP client timeout mutated or unbounded")
	}
	if _, err := r.Resolve(context.Background(), "", "linux", "amd64"); err == nil {
		t.Fatal("network failure accepted")
	}
}

func TestCacheExpiryAndBound(t *testing.T) {
	r, requests := testResolver(t, metadata("v1.2.3", "linux", "amd64"), goodDigest+" crow-linux-amd64.tar.gz\n")
	key := "\x00linux\x00amd64"
	r.cache[key] = cached{asset: Asset{Version: "old"}, expires: time.Now().Add(-time.Second)}
	got, err := r.Resolve(context.Background(), "", "linux", "amd64")
	if err != nil || got.Version != "v1.2.3" || requests.Load() != 2 {
		t.Fatalf("expired cache was reused: %+v %v (%d requests)", got, err, requests.Load())
	}
	delete(r.cache, key)
	for i := 0; i < maxCacheEntries; i++ {
		r.cache[fmt.Sprint(i)] = cached{expires: time.Now().Add(time.Minute)}
	}
	if _, err := r.Resolve(context.Background(), "", "linux", "amd64"); err != nil {
		t.Fatal(err)
	}
	if len(r.cache) != maxCacheEntries || r.cache[key].asset.Version != "v1.2.3" {
		t.Fatalf("cache did not evict for newest result: size %d", len(r.cache))
	}
}

func TestSemanticVersionValidation(t *testing.T) {
	for _, tag := range []string{"v0.1.0", "v1.2.3-rc.1", "v1.2.3-rc.1+build.2", "v1.2.3+build-meta", "v1.2.3-0"} {
		if !tagPattern.MatchString(tag) {
			t.Fatalf("valid tag rejected: %s", tag)
		}
	}
	for _, tag := range []string{"v01.2.3", "v1.2.3-01", "v1.2.3-rc..1", "v1.2.3+build..1", "v1.2.3-", "v1.2.3+"} {
		if tagPattern.MatchString(tag) {
			t.Fatalf("invalid tag accepted: %s", tag)
		}
	}
}
