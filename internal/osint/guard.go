package osint

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Network limits applied to every OSINT collection request.
const (
	MaxRedirects   = 5
	MaxBodyBytes   = 10 << 20
	RequestTimeout = 30 * time.Second
	UserAgent      = "Unjess-OSINT/1.0 (passive public-source collection)"
)

// ProviderHosts are fixed public-data endpoints the collectors may contact in
// addition to in-scope hosts. The *subject* of a provider query must still be
// in scope.
var ProviderHosts = map[string]bool{
	"rdap.org":         true,
	"crt.sh":           true,
	"rdap.arin.net":    true,
	"rdap.db.ripe.net": true,
	// search
	"html.duckduckgo.com": true,
	// archives
	"web.archive.org": true,
	"archive.org":     true,
	// username platforms (public profile APIs)
	"api.github.com":             true,
	"gitlab.com":                 true,
	"www.reddit.com":             true,
	"keybase.io":                 true,
	"hacker-news.firebaseio.com": true,
	"hub.docker.com":             true,
	"api.chess.com":              true,
	"en.gravatar.com":            true,
	"gravatar.com":               true,
	// breach data
	"haveibeenpwned.com": true,
	"leakcheck.io":       true,
	// payment and blockchain
	"lookup.binlist.net": true,
	"blockstream.info":   true,
	"eth.blockscout.com": true,
}

var allowedPorts = map[string]bool{"": true, "80": true, "443": true, "8080": true, "8443": true}

var blockedCIDRs = mustCIDRs(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32",
	"fc00::/7", "fe80::/10", "ff00::/8",
)

func mustCIDRs(list ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// IsPublicIP reports whether ip is a globally routable unicast address.
// Loopback, private, link-local, metadata-service, multicast and reserved
// ranges are never public OSINT targets.
func IsPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range blockedCIDRs {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// Blocked is returned when a guardrail refuses an action.
type Blocked struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

func (b *Blocked) Error() string { return fmt.Sprintf("blocked by guardrail %q: %s", b.Rule, b.Detail) }

// ValidateURL checks scheme, userinfo, host and port. It does not resolve DNS.
func ValidateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, &Blocked{"url_syntax", err.Error()}
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, &Blocked{"scheme", "only http and https are permitted, got " + u.Scheme}
	}
	if u.User != nil {
		return nil, &Blocked{"credentials_in_url", "URLs carrying credentials are not permitted"}
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, &Blocked{"host", "URL has no host"}
	}
	if !allowedPorts[u.Port()] {
		return nil, &Blocked{"port", "port " + u.Port() + " is not permitted"}
	}
	if ip := net.ParseIP(host); ip != nil && !IsPublicIP(ip) {
		return nil, &Blocked{"non_public_address", host + " is not a public address"}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan") {
		return nil, &Blocked{"non_public_host", host + " is not a public host name"}
	}
	return u, nil
}

// HostInScope reports whether host is covered by the case scope. A scope entry
// "example.com" covers example.com and any subdomain. "*" covers everything and
// must have been explicitly approved by the user with the plan.
func HostInScope(scope []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, s := range scope {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if s == "*" || s == "all" || s == "any" {
			return true
		}
		s = strings.TrimPrefix(s, "*.")
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// publicControl is a net.Dialer control function that refuses to connect to a
// non-public address. It runs against the address actually being dialed, which
// defeats DNS rebinding between validation and connection.
func publicControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return &Blocked{"dial_address", err.Error()}
	}
	ip := net.ParseIP(host)
	if !IsPublicIP(ip) {
		return &Blocked{"non_public_address", host + " resolved to a non-public address"}
	}
	return nil
}

// NewGuardedClient returns an HTTP client that enforces the network guardrails.
// allow is called for every request URL including each redirect hop and must
// return a *Blocked error to refuse it. hops collects the redirect chain.
func NewGuardedClient(allow func(*url.URL) error, hops *[]string) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: publicControl}
	tr := &http.Transport{
		Proxy:                  nil, // never route through environment proxies
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     false,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return &Blocked{"redirect_limit", fmt.Sprintf("more than %d redirects", MaxRedirects)}
			}
			if _, err := ValidateURL(req.URL.String()); err != nil {
				return err
			}
			if allow != nil {
				if err := allow(req.URL); err != nil {
					return err
				}
			}
			if hops != nil {
				*hops = append(*hops, req.URL.String())
			}
			return nil
		},
	}
}

// IsBlocked unwraps a *Blocked error, including those wrapped in url.Error.
func IsBlocked(err error) (*Blocked, bool) {
	var b *Blocked
	if errors.As(err, &b) {
		return b, true
	}
	return nil, false
}

// ResolvePublic resolves host and fails unless every answer is public.
func ResolvePublic(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !IsPublicIP(ip) {
			return nil, &Blocked{"non_public_address", host + " is not a public address"}
		}
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if !IsPublicIP(a.IP) {
			return nil, &Blocked{"non_public_address", host + " resolves to non-public address " + a.IP.String()}
		}
		out = append(out, a.IP)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return out, nil
}
