// Package providerkit supplies shared, SDK-free runtime primitives for cloud
// provider adapters: safe redirect-disabled HTTP clients, bounded concurrency-safe
// credential/config caches, and O(1) declarative native operation routers.
package providerkit

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// NoRedirect prevents net/http from automatically following redirects, protecting
// Authorization Bearer tokens and signed headers from leaking across hosts.
func NoRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

type noRedirectTransport struct {
	next         http.RoundTripper
	requireHTTPS bool
	rejectDotDot bool
}

func (t noRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("providerkit: nil request URL")
	}
	if t.requireHTTPS && !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("providerkit: refusing non-HTTPS cloud request scheme %q", req.URL.Scheme)
	}
	if t.rejectDotDot && hasDotDotPathSegment(req.URL.Path, req.URL.EscapedPath()) {
		return nil, errors.New("providerkit: refusing request with path traversal segment")
	}
	base := t.next
	if base == nil {
		base = dynamicDefaultTransport{}
	}
	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp != nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, fmt.Errorf("providerkit: blocked HTTP %d redirect", resp.StatusCode)
	}
	return resp, nil
}

func hasDotDotPathSegment(paths ...string) bool {
	for _, p := range paths {
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

// NoRedirectTransport wraps next to fail closed on any HTTP 3xx redirect response
// (preventing SDK http.Clients with default CheckRedirect from leaking custom STS
// headers like X-TC-Token or x-acs-security-token). When requireHTTPS is true,
// plaintext http:// requests are also refused before hitting the wire.
func NoRedirectTransport(next http.RoundTripper, requireHTTPS bool) http.RoundTripper {
	return noRedirectTransport{next: next, requireHTTPS: requireHTTPS, rejectDotDot: true}
}

type dynamicDefaultTransport struct{}

func (dynamicDefaultTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if http.DefaultClient != nil && http.DefaultClient.Transport != nil {
		return http.DefaultClient.Transport.RoundTrip(req)
	}
	return http.DefaultTransport.RoundTrip(req)
}

var sharedSafeClient = &http.Client{
	Transport:     dynamicDefaultTransport{},
	CheckRedirect: NoRedirect,
}

// SafeTransport returns a RoundTripper that delegates to the active default
// transport, reusing its keep-alive connection pool while honoring test overrides.
func SafeTransport() http.RoundTripper {
	return dynamicDefaultTransport{}
}

// SafeHTTPClient returns a shared redirect-disabled HTTP client that reuses the
// active transport connection pool while honoring test transport overrides.
func SafeHTTPClient() *http.Client {
	return sharedSafeClient
}

// NewSafeHTTPClient creates a dedicated redirect-disabled HTTP client with timeout.
func NewSafeHTTPClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = dynamicDefaultTransport{}
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: NoRedirect,
	}
}
