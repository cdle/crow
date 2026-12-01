// Package releases resolves immutable Crow binaries published by GitHub Actions.
// It performs anonymous, bounded reads and returns commands suitable for the
// updater package; it never executes or stages an archive.
package releases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"crow/internal/releasehttp"
)

const (
	defaultAPIBase  = "https://api.github.com"
	maxMetadata     = 2 << 20
	maxChecksums    = 1 << 20
	cacheDuration   = 60 * time.Second
	maxCacheEntries = 256
)

var tagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
var digestPattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
var platformPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// Asset is an immutable release archive and its SHA-256 digest.
type Asset struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
}

type Resolver struct {
	client          *http.Client
	apiBase         string
	mu              sync.Mutex
	cache           map[string]cached
	flight          map[string]*call
	requestInterval time.Duration
	nextRequest     time.Time
}

type cached struct {
	asset   Asset
	expires time.Time
}
type call struct {
	done  chan struct{}
	asset Asset
	err   error
}

type release struct {
	TagName string  `json:"tag_name"`
	Draft   bool    `json:"draft"`
	Pre     bool    `json:"prerelease"`
	Assets  []asset `json:"assets"`
}
type asset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
}

// New creates a production resolver for cdle/crow.
func New() *Resolver {
	r, _ := newWithHTTPClient(&http.Client{Transport: releasehttp.Transport(), Timeout: 30 * time.Second}, defaultAPIBase)
	r.requestInterval = time.Second
	return r
}

// newWithHTTPClient isolates HTTP injection for package tests. Production uses New.
func newWithHTTPClient(client *http.Client, apiBase string) (*Resolver, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copy := *client
	client = &copy
	if client.Timeout == 0 || client.Timeout > 30*time.Second {
		client.Timeout = 30 * time.Second
	}
	client.CheckRedirect = checkRedirect
	u, err := url.Parse(strings.TrimRight(apiBase, "/"))
	if err != nil || u.User != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("release API base must be an absolute HTTP(S) URL")
	}
	return &Resolver{client: client, apiBase: strings.TrimRight(apiBase, "/"), cache: make(map[string]cached), flight: make(map[string]*call)}, nil
}

// Resolve returns the exact platform archive for version, or the newest stable
// release when version is empty. Successful results are cached for one minute.
func (r *Resolver) Resolve(ctx context.Context, version, goos, goarch string) (Asset, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(version) > 128 || version != "" && !tagPattern.MatchString(version) {
		return Asset{}, errors.New("release version must be a valid v-prefixed semantic version")
	}
	if !platformPattern.MatchString(goos) || !platformPattern.MatchString(goarch) {
		return Asset{}, errors.New("invalid release platform")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	key := version + "\x00" + goos + "\x00" + goarch
	r.mu.Lock()
	if value, ok := r.cache[key]; ok && time.Now().Before(value.expires) {
		r.mu.Unlock()
		return value.asset, nil
	}
	if in, ok := r.flight[key]; ok {
		r.mu.Unlock()
		select {
		case <-in.done:
			return in.asset, in.err
		case <-ctx.Done():
			return Asset{}, ctx.Err()
		}
	}
	in := &call{done: make(chan struct{})}
	r.flight[key] = in
	r.mu.Unlock()
	assetValue, err := r.resolve(ctx, version, goos, goarch)
	r.mu.Lock()
	in.asset, in.err = assetValue, err
	if err == nil {
		if len(r.cache) >= maxCacheEntries {
			for entry := range r.cache {
				delete(r.cache, entry)
				break
			}
		}
		r.cache[key] = cached{asset: assetValue, expires: time.Now().Add(cacheDuration)}
	}
	delete(r.flight, key)
	close(in.done)
	r.mu.Unlock()
	return assetValue, err
}

func (r *Resolver) resolve(ctx context.Context, requested, goos, goarch string) (Asset, error) {
	endpoint := r.apiBase + "/repos/cdle/crow/releases/latest"
	if requested != "" {
		endpoint = r.apiBase + "/repos/cdle/crow/releases/tags/" + url.PathEscape(requested)
	}
	var metadata release
	if err := r.getJSON(ctx, endpoint, &metadata, maxMetadata); err != nil {
		return Asset{}, err
	}
	if metadata.Draft || len(metadata.TagName) > 128 || !tagPattern.MatchString(metadata.TagName) || requested == "" && (metadata.Pre || strings.Contains(strings.SplitN(metadata.TagName, "+", 2)[0], "-")) {
		return Asset{}, errors.New("GitHub release is not a stable semantic-version release")
	}
	if requested != "" && metadata.TagName != requested {
		return Asset{}, errors.New("GitHub release tag mismatch")
	}
	name := fmt.Sprintf("crow-%s-%s.tar.gz", goos, goarch)
	var archive asset
	var sums asset
	for _, candidate := range metadata.Assets {
		if candidate.Name == name {
			if archive.Name != "" {
				return Asset{}, errors.New("release contains duplicate platform assets")
			}
			archive = candidate
		}
		if candidate.Name == "SHA256SUMS" {
			if sums.Name != "" {
				return Asset{}, errors.New("release contains duplicate checksum assets")
			}
			sums = candidate
		}
	}
	if archive.Name == "" || sums.Name == "" {
		return Asset{}, errors.New("release is missing the platform archive or SHA256SUMS")
	}
	canonical, err := canonicalAssetURL(metadata.TagName, name, archive.URL)
	if err != nil {
		return Asset{}, err
	}
	checksumURL, err := canonicalChecksumURL(metadata.TagName, sums.URL)
	if err != nil {
		return Asset{}, err
	}
	checksumBody, err := r.getBytes(ctx, checksumURL, maxChecksums)
	if err != nil {
		return Asset{}, err
	}
	digest, err := checksumFor(checksumBody, name)
	if err != nil {
		return Asset{}, err
	}
	if archive.Digest != "" {
		if !strings.HasPrefix(strings.ToLower(archive.Digest), "sha256:") || !strings.EqualFold(strings.TrimPrefix(strings.ToLower(archive.Digest), "sha256:"), digest) {
			return Asset{}, errors.New("GitHub asset digest disagrees with SHA256SUMS")
		}
	}
	return Asset{Version: metadata.TagName, URL: canonical, SHA256: digest, GOOS: goos, GOARCH: goarch}, nil
}

func canonicalAssetURL(version, name, supplied string) (string, error) {
	u, err := url.Parse(supplied)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("release archive URL is not canonical GitHub HTTPS")
	}
	want := "/cdle/crow/releases/download/" + version + "/" + name
	if u.EscapedPath() != want {
		return "", errors.New("release archive URL has an unexpected path")
	}
	return "https://github.com" + want, nil
}
func canonicalChecksumURL(version, supplied string) (string, error) {
	u, err := url.Parse(supplied)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.EscapedPath() != "/cdle/crow/releases/download/"+version+"/SHA256SUMS" {
		return "", errors.New("SHA256SUMS URL is not canonical GitHub HTTPS")
	}
	return "https://github.com" + u.EscapedPath(), nil
}

func (r *Resolver) getJSON(ctx context.Context, endpoint string, value any, limit int64) error {
	body, err := r.getBytes(ctx, endpoint, limit)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	if err := decoder.Decode(value); err != nil {
		return fmt.Errorf("decode GitHub release metadata: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("GitHub release metadata must contain one object")
	}
	return nil
}
func (r *Resolver) getBytes(ctx context.Context, endpoint string, limit int64) ([]byte, error) {
	if r.requestInterval > 0 {
		r.mu.Lock()
		now := time.Now()
		when := r.nextRequest
		if when.Before(now) {
			when = now
		}
		r.nextRequest = when.Add(r.requestInterval)
		r.mu.Unlock()
		if wait := time.Until(when); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
	} else {
		req.Header.Set("Accept", "application/octet-stream")
	}
	req.Header.Set("User-Agent", "crow-release-resolver")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub request returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, errors.New("GitHub response exceeds size limit")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("GitHub response exceeds size limit")
	}
	return body, nil
}

func checksumFor(data []byte, name string) (string, error) {
	found := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || !digestPattern.MatchString(fields[0]) {
			return "", errors.New("SHA256SUMS contains a malformed line")
		}
		if strings.TrimPrefix(fields[1], "*") == name {
			if found != "" {
				return "", errors.New("SHA256SUMS contains duplicate platform archive entries")
			}
			found = strings.ToLower(fields[0])
		}
	}
	if found == "" {
		return "", errors.New("SHA256SUMS does not contain the exact platform archive")
	}
	return found, nil
}

func checkRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many GitHub redirects")
	}
	if request.URL.Scheme != "https" || request.URL.User != nil || request.URL.Fragment != "" {
		return errors.New("GitHub redirect must use HTTPS")
	}
	switch request.URL.Host {
	case "github.com", "api.github.com":
		if request.URL.RawQuery != "" || request.URL.ForceQuery {
			return errors.New("GitHub redirect contains unexpected query")
		}
		return nil
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return nil // GitHub CDN URLs carry signed query parameters.
	default:
		return errors.New("GitHub redirect left the release asset hosts")
	}
}
