package httpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"
	"time"
)

var (
	// ErrBlockedIP is returned when a resolved IP falls inside a blocked IANA special-use range.
	ErrBlockedIP = errors.New("connection to blocked IP range denied")
	// ErrDisallowedScheme is returned when a URL uses an unpermitted scheme or port.
	ErrDisallowedScheme = errors.New("disallowed URL scheme or port")
	// ErrTooManyRedirects is returned when the redirect limit is exceeded.
	ErrTooManyRedirects = errors.New("too many redirects")
)

var blockedPrefixes = mustParsePrefixes(
	// IPv4 special-use ranges (IANA RFC 6890 / RFC 5735)
	"0.0.0.0/8",          // This host on this network
	"10.0.0.0/8",         // Private-Use
	"100.64.0.0/10",      // Shared Address Space (CGNAT)
	"127.0.0.0/8",        // Loopback
	"169.254.0.0/16",     // Link-Local (cloud metadata)
	"172.16.0.0/12",      // Private-Use
	"192.0.0.0/24",       // IETF Protocol Assignments
	"192.0.2.0/24",       // Documentation (TEST-NET-1)
	"192.168.0.0/16",     // Private-Use
	"198.18.0.0/15",      // Benchmarking
	"198.51.100.0/24",    // Documentation (TEST-NET-2)
	"203.0.113.0/24",     // Documentation (TEST-NET-3)
	"224.0.0.0/4",        // Multicast
	"240.0.0.0/4",        // Reserved / Broadcast (includes 255.255.255.255/32)
	// IPv6 special-use ranges
	"::/128",        // Unspecified
	"::1/128",       // Loopback
	"64:ff9b::/96",  // IPv4-IPv6 Translation (NAT64)
	"64:ff9b:1::/48",
	"100::/64",      // Discard-Only
	"2001::/32",     // Teredo
	"2001:db8::/32", // Documentation
	"2002::/16",     // 6to4
	"fc00::/7",      // Unique-Local (ULA)
	"fe80::/10",     // Link-Local Unicast
	"ff00::/8",      // Multicast
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsBlockedIP validates an IP address after unmapping IPv4-mapped IPv6 addresses (::ffff:).
// It blocks all IANA non-public / special-use IPv4 and IPv6 ranges.
func IsBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	unmapped := ip.Unmap()
	for _, p := range blockedPrefixes {
		if p.Contains(unmapped) {
			return true
		}
	}
	return false
}

// Options configures SafeClient behavior.
type Options struct {
	MaxBytes            int64
	MaxRedirects        int
	Timeout             time.Duration
	AllowHTTPForCRL     bool
	AllowLoopbackForDev bool // Strictly for unit tests using httptest.NewTLSServer
}

// Option is a functional option for SafeClient.
type Option func(*Options)

// WithMaxBytes caps response body reads via io.LimitReader.
func WithMaxBytes(n int64) Option {
	return func(o *Options) { o.MaxBytes = n }
}

// WithMaxRedirects caps HTTP redirect hops (default 3).
func WithMaxRedirects(n int) Option {
	return func(o *Options) { o.MaxRedirects = n }
}

// WithTimeout sets the overall client timeout (default 30s).
func WithTimeout(d time.Duration) Option {
	return func(o *Options) { o.Timeout = d }
}

// WithAllowHTTPForCRL enables http://:80 strictly for self-authenticated X.509 CRL downloads
// in odkn trust sync, while keeping post-DNS SSRF blocking intact.
func WithAllowHTTPForCRL() Option {
	return func(o *Options) { o.AllowHTTPForCRL = true }
}

// SafeClient enforces HTTPS-only (except opt-in CRL HTTP:80), redirect checks, and post-DNS
// socket-level SSRF protection via net.Dialer.Control.
type SafeClient struct {
	opts   Options
	client *http.Client
}

// NewSafeClient constructs a hardened HTTP client with Proxy: nil and net.Dialer.Control SSRF guard.
func NewSafeClient(opts ...Option) *SafeClient {
	cfg := Options{
		MaxBytes:     10 << 20, // 10 MiB default
		MaxRedirects: 3,
		Timeout:      30 * time.Second,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if cfg.AllowLoopbackForDev {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid dial address %q", ErrBlockedIP, address)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || IsBlockedIP(addr) {
				return fmt.Errorf("%w: %s", ErrBlockedIP, host)
			}
			return nil
		},
	}

	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}

	sc := &SafeClient{opts: cfg}
	sc.client = &http.Client{
		Transport:     transport,
		Timeout:       cfg.Timeout,
		CheckRedirect: sc.CheckRedirect,
	}
	return sc
}

// NewSafeClientForTest wraps an httptest.Server's *http.Client while preserving URL/redirect guards.
func NewSafeClientForTest(base *http.Client, opts ...Option) *SafeClient {
	cfg := Options{
		MaxBytes:            10 << 20,
		MaxRedirects:        3,
		Timeout:             30 * time.Second,
		AllowLoopbackForDev: true,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	sc := &SafeClient{opts: cfg}
	clone := *base
	clone.CheckRedirect = sc.CheckRedirect
	sc.client = &clone
	return sc
}

// ValidateURL enforces allowed scheme and port rules before issuing or following a request.
func (s *SafeClient) ValidateURL(rawURL *url.URL) error {
	if rawURL == nil || rawURL.Host == "" {
		return fmt.Errorf("%w: empty URL", ErrDisallowedScheme)
	}
	portStr := rawURL.Port()
	switch rawURL.Scheme {
	case "https":
		if portStr != "" && portStr != "443" && !s.opts.AllowLoopbackForDev {
			return fmt.Errorf("%w: https port %s not allowed", ErrDisallowedScheme, portStr)
		}
		return nil
	case "http":
		if !s.opts.AllowHTTPForCRL {
			return fmt.Errorf("%w: http scheme disallowed", ErrDisallowedScheme)
		}
		if portStr != "" && portStr != "80" && !s.opts.AllowLoopbackForDev {
			return fmt.Errorf("%w: http port %s not allowed", ErrDisallowedScheme, portStr)
		}
		return nil
	default:
		return fmt.Errorf("%w: scheme %q", ErrDisallowedScheme, rawURL.Scheme)
	}
}

// CheckRedirect enforces hop count and prevents HTTPS->HTTP downgrade on redirects.
func (s *SafeClient) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > s.opts.MaxRedirects {
		return fmt.Errorf("%w: exceeded %d hops", ErrTooManyRedirects, s.opts.MaxRedirects)
	}
	if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("%w: HTTPS to %s downgrade blocked", ErrDisallowedScheme, req.URL.Scheme)
	}
	return s.ValidateURL(req.URL)
}

// Response wraps a bounded HTTP response.
type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Truncated  bool
}

// Do executes an HTTP request with URL validation, post-DNS SSRF blocking, and bounded body reading.
func (s *SafeClient) Do(ctx context.Context, method, targetURL string, headers map[string]string, maxBytes int64) (*Response, error) {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	if err := s.ValidateURL(parsed); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	limit := s.opts.MaxBytes
	if maxBytes > 0 && (limit == 0 || maxBytes < limit) {
		limit = maxBytes
	}

	var body []byte
	truncated := false
	if limit > 0 {
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			truncated = true
			data = data[:limit]
		}
		body = data
	} else {
		body, err = io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
	}

	return &Response{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header.Clone(),
		Body:       body,
		Truncated:  truncated,
	}, nil
}

// ParseContentRangeTotal extracts total byte size from a Content-Range header (e.g. "bytes 0-7/1024").
func ParseContentRangeTotal(header string) (int64, bool) {
	if header == "" {
		return 0, false
	}
	slash := -1
	for i := len(header) - 1; i >= 0; i-- {
		if header[i] == '/' {
			slash = i
			break
		}
	}
	if slash == -1 || slash+1 >= len(header) {
		return 0, false
	}
	total, err := strconv.ParseInt(header[slash+1:], 10, 64)
	if err != nil || total < 0 {
		return 0, false
	}
	return total, true
}
