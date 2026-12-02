package httpclient

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

func TestIsBlockedIP_AllIANARanges(t *testing.T) {
	blocked := []string{
		"0.0.0.1",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"64:ff9b::192.0.2.1",
		"2001::1",
		"2001:db8::1",
		"2002::1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip) {
			t.Errorf("expected IP %s to be blocked", s)
		}
	}
	if !IsBlockedIP(netip.Addr{}) {
		t.Errorf("expected invalid IP to be blocked")
	}

	allowed := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if IsBlockedIP(ip) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}
}

func TestCheckRedirectAndURLValidation(t *testing.T) {
	sc := NewSafeClient()

	uHTTP, _ := url.Parse("http://example.org/data.csv")
	if err := sc.ValidateURL(uHTTP); !errors.Is(err, ErrDisallowedScheme) {
		t.Fatalf("expected http disallowed by default, got %v", err)
	}
	uPort, _ := url.Parse("https://example.org:8443/data.csv")
	if err := sc.ValidateURL(uPort); !errors.Is(err, ErrDisallowedScheme) {
		t.Fatalf("expected non-443 https port disallowed, got %v", err)
	}
	uOK, _ := url.Parse("https://example.org/data.csv")
	if err := sc.ValidateURL(uOK); err != nil {
		t.Fatalf("expected https:443 allowed, got %v", err)
	}

	// Downgrade redirect HTTPS -> HTTP must be rejected.
	reqHTTPS, _ := http.NewRequest(http.MethodGet, "https://example.org/a", nil)
	reqHTTP, _ := http.NewRequest(http.MethodGet, "http://example.org/b", nil)
	if err := sc.CheckRedirect(reqHTTP, []*http.Request{reqHTTPS}); !errors.Is(err, ErrDisallowedScheme) {
		t.Fatalf("expected HTTPS->HTTP downgrade rejected, got %v", err)
	}

	// Max redirects (>3) rejected.
	via := []*http.Request{reqHTTPS, reqHTTPS, reqHTTPS, reqHTTPS}
	if err := sc.CheckRedirect(reqHTTPS, via); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects, got %v", err)
	}

	// WithAllowHTTPForCRL permits http://:80 only.
	crlClient := NewSafeClient(WithAllowHTTPForCRL())
	if err := crlClient.ValidateURL(uHTTP); err != nil {
		t.Fatalf("expected http:80 allowed for CRL client, got %v", err)
	}
	uHTTP8080, _ := url.Parse("http://example.org:8080/ca.crl")
	if err := crlClient.ValidateURL(uHTTP8080); !errors.Is(err, ErrDisallowedScheme) {
		t.Fatalf("expected http:8080 disallowed for CRL client, got %v", err)
	}
	// Even CRL client blocks HTTPS -> HTTP downgrade.
	if err := crlClient.CheckRedirect(reqHTTP, []*http.Request{reqHTTPS}); !errors.Is(err, ErrDisallowedScheme) {
		t.Fatalf("expected HTTPS->HTTP downgrade blocked even on CRL client, got %v", err)
	}
}
