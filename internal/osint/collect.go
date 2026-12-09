package osint

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// FetchResult is what a guarded capture returns to the calling agent.
type FetchResult struct {
	RequestURL string         `json:"request_url"`
	FinalURL   string         `json:"final_url"`
	Status     int            `json:"status"`
	Redirects  []string       `json:"redirects,omitempty"`
	Truncated  bool           `json:"truncated,omitempty"`
	Body       EvidenceRecord `json:"body_evidence"`
	Meta       EvidenceRecord `json:"meta_evidence"`
	Preview    string         `json:"preview,omitempty"`
	CiteHint   string         `json:"cite_hint"`
}

type tlsInfo struct {
	Version    string   `json:"version"`
	Subject    string   `json:"leaf_subject"`
	Issuer     string   `json:"leaf_issuer"`
	NotBefore  string   `json:"not_before"`
	NotAfter   string   `json:"not_after"`
	DNSNames   []string `json:"dns_names,omitempty"`
	LeafSHA256 string   `json:"leaf_sha256"`
}

type fetchMeta struct {
	RequestURL string              `json:"request_url"`
	FinalURL   string              `json:"final_url"`
	Redirects  []string            `json:"redirects"`
	Status     int                 `json:"status"`
	Proto      string              `json:"proto"`
	Headers    map[string][]string `json:"response_headers"`
	RemoteAddr string              `json:"remote_addr"`
	TLS        *tlsInfo            `json:"tls,omitempty"`
	FetchedAt  string              `json:"fetched_at"`
	DurationMS int64               `json:"duration_ms"`
	BodySHA256 string              `json:"body_sha256"`
	BodyBytes  int                 `json:"body_bytes"`
	Truncated  bool                `json:"truncated"`
	UserAgent  string              `json:"user_agent"`
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	}
	return fmt.Sprintf("0x%04x", v)
}

// fetchGuarded performs one passive GET under every network guardrail and
// stores the body and a metadata record as evidence. subject is the host the
// query is about; it must be in scope. When provider is true the request host
// must be a fixed public-data provider, and redirects to other public hosts
// (registry RDAP servers) are permitted.
func (s *Store) fetchGuarded(ctx context.Context, actor, rawURL, subject string, provider bool, kind string) (*FetchResult, error) {
	return s.fetchGuardedH(ctx, actor, rawURL, subject, provider, kind, nil)
}

// fetchGuardedH is fetchGuarded with extra request headers (for example a
// provider API key). Request headers are never written to evidence or logs.
func (s *Store) fetchGuardedH(ctx context.Context, actor, rawURL, subject string, provider bool, kind string, headers map[string]string) (*FetchResult, error) {
	st, err := s.Load()
	if err != nil {
		return nil, err
	}
	deny := func(b *Blocked) (*FetchResult, error) {
		s.LogBlocked(actor, b)
		return nil, b
	}
	if err := st.RequireCollect(); err != nil {
		return deny(err.(*Blocked))
	}
	u, err := ValidateURL(rawURL)
	if err != nil {
		return deny(err.(*Blocked))
	}
	host := strings.ToLower(u.Hostname())
	effSubject := subject
	if !provider {
		effSubject = host
	}
	if err := st.RequireCollectorTarget(kind, effSubject); err != nil {
		return deny(err.(*Blocked))
	}
	if provider {
		if !ProviderHosts[host] {
			return deny(&Blocked{"provider_host", host + " is not an approved public-data provider"})
		}
		if !InScope(st.Scope, subject) {
			return deny(&Blocked{"out_of_scope", subject + " is outside the approved scope " + strings.Join(st.Scope, ", ")})
		}
	} else if !HostInScope(st.Scope, host) {
		return deny(&Blocked{"out_of_scope", host + " is outside the approved scope " + strings.Join(st.Scope, ", ")})
	}
	if _, err := ResolvePublic(ctx, host); err != nil {
		if b, ok := IsBlocked(err); ok {
			return deny(b)
		}
		return nil, fmt.Errorf("cannot resolve %s: %w", host, err)
	}

	var hops []string
	allow := func(next *url.URL) error {
		nh := strings.ToLower(next.Hostname())
		if provider {
			if ProviderHosts[nh] {
				return nil
			}
			// RDAP bootstrap (rdap.org) legitimately redirects to authoritative registry RDAP servers.
			if kind == KindRDAP && isRDAPHost(nh) {
				return nil
			}
			return &Blocked{"provider_redirect", "provider redirect to " + nh + " is not an approved provider host"}
		}
		if !HostInScope(st.Scope, nh) {
			return &Blocked{"out_of_scope", "redirect to " + nh + " leaves the approved scope"}
		}
		return nil
	}
	client := NewGuardedClient(allow, &hops)
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	var remote string
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if i.Conn != nil {
			remote = i.Conn.RemoteAddr().String()
		}
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "text/html,application/json,application/rdap+json,text/plain;q=0.9,*/*;q=0.5")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if !provider {
		subject = host
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if b, ok := IsBlocked(err); ok {
			return deny(b)
		}
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading body: %w", err)
	}
	truncated := len(body) > MaxBodyBytes
	if truncated {
		body = body[:MaxBodyBytes]
	}
	if remote != "" {
		if ip, _, e := net.SplitHostPort(remote); e == nil && !IsPublicIP(net.ParseIP(ip)) {
			return deny(&Blocked{"non_public_address", "connection went to " + ip})
		}
	}
	bodySum := sha256.Sum256(body)
	meta := fetchMeta{
		RequestURL: u.String(), FinalURL: resp.Request.URL.String(), Redirects: hops, Status: resp.StatusCode,
		Proto: resp.Proto, Headers: resp.Header, RemoteAddr: remote,
		FetchedAt: start.UTC().Format(time.RFC3339Nano), DurationMS: time.Since(start).Milliseconds(),
		BodySHA256: hex.EncodeToString(bodySum[:]), BodyBytes: len(body), Truncated: truncated, UserAgent: UserAgent,
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		sum := sha256.Sum256(leaf.Raw)
		meta.TLS = &tlsInfo{
			Version: tlsVersionName(resp.TLS.Version), Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
			NotBefore: leaf.NotBefore.UTC().Format(time.RFC3339), NotAfter: leaf.NotAfter.UTC().Format(time.RFC3339),
			DNSNames: leaf.DNSNames, LeafSHA256: hex.EncodeToString(sum[:]),
		}
	}
	mediaType := resp.Header.Get("Content-Type")
	bodyRec, err := s.CaptureEvidence(actor, EvidenceRecord{
		Name: kind + ":" + u.Hostname() + u.EscapedPath(), Kind: kind, MediaType: mediaType, SourceURL: meta.FinalURL, Subject: subject,
	}, body)
	if err != nil {
		return nil, err
	}
	metaJSON, _ := json.MarshalIndent(meta, "", "  ")
	metaRec, err := s.CaptureEvidence(actor, EvidenceRecord{
		Name: kind + "-meta:" + u.Hostname(), Kind: kind + "_meta", MediaType: "application/json", SourceURL: meta.FinalURL, Subject: subject,
	}, metaJSON)
	if err != nil {
		return nil, err
	}
	return &FetchResult{
		RequestURL: meta.RequestURL, FinalURL: meta.FinalURL, Status: meta.Status, Redirects: hops, Truncated: truncated,
		Body: bodyRec, Meta: metaRec, Preview: NumberedPreview(body, 120, 240),
		CiteHint: "cite body text as {evidence: body_evidence.sha256, locator: lines:a-b, value: <exact text>}; cite headers or TLS facts from meta_evidence with json:/response_headers/... or json:/tls/...",
	}, nil
}

// Fetch captures a web page that is inside the approved scope.
func (s *Store) Fetch(ctx context.Context, actor, rawURL string) (*FetchResult, error) {
	return s.fetchGuarded(ctx, actor, rawURL, "", false, "web")
}

// NumberedPreview returns a line-numbered view of text content so that
// agents can cite precise line spans. Binary content is described, not shown.
func NumberedPreview(data []byte, maxLines, maxCols int) string {
	probe := data
	if len(probe) > 1024 {
		probe = probe[:1024]
	}
	if !utf8.Valid(probe) && !utf8.Valid(probe[:len(probe)-min(3, len(probe))]) {
		return fmt.Sprintf("[binary content, %d bytes; cite with bytes:a-b]", len(data))
	}
	for _, b := range probe {
		if b == 0 {
			return fmt.Sprintf("[binary content, %d bytes; cite with bytes:a-b]", len(data))
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var sb strings.Builder
	for i, l := range lines {
		if i >= maxLines {
			fmt.Fprintf(&sb, "... %d more line(s); the full artifact is stored and citable by line number\n", len(lines)-i)
			break
		}
		if r := []rune(l); len(r) > maxCols {
			l = string(r[:maxCols]) + " [line truncated in preview]"
		}
		fmt.Fprintf(&sb, "%d: %s\n", i+1, l)
	}
	return sb.String()
}

// DNSDocument is the evidence record written by DNSLookup.
type DNSDocument struct {
	Domain    string            `json:"domain"`
	QueriedAt string            `json:"queried_at"`
	Resolver  string            `json:"resolver"`
	A         []string          `json:"a,omitempty"`
	AAAA      []string          `json:"aaaa,omitempty"`
	CNAME     string            `json:"cname,omitempty"`
	MX        []map[string]any  `json:"mx,omitempty"`
	NS        []string          `json:"ns,omitempty"`
	TXT       []string          `json:"txt,omitempty"`
	Errors    map[string]string `json:"errors,omitempty"`
}

// DNSLookup records A/AAAA/CNAME/MX/NS/TXT answers for an in-scope domain.
func (s *Store) DNSLookup(ctx context.Context, actor, domain string) (EvidenceRecord, *DNSDocument, error) {
	var rec EvidenceRecord
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	st, err := s.Load()
	if err != nil {
		return rec, nil, err
	}
	if err := st.RequireCollect(); err != nil {
		s.LogBlocked(actor, err.(*Blocked))
		return rec, nil, err
	}
	if domain == "" || strings.ContainsAny(domain, " /:@") || net.ParseIP(domain) != nil {
		return rec, nil, &Blocked{"dns_subject", "provide a bare domain name"}
	}
	if err := st.RequireCollectorTarget("dns", domain); err != nil {
		s.LogBlocked(actor, err.(*Blocked))
		return rec, nil, err
	}
	if !InScope(st.Scope, domain) {
		b := &Blocked{"out_of_scope", domain + " is outside the approved scope " + strings.Join(st.Scope, ", ")}
		s.LogBlocked(actor, b)
		return rec, nil, b
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r := net.DefaultResolver
	doc := &DNSDocument{Domain: domain, QueriedAt: time.Now().UTC().Format(time.RFC3339Nano), Resolver: "operating system resolver", Errors: map[string]string{}}
	if ips, err := r.LookupIPAddr(ctx, domain); err == nil {
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				doc.A = append(doc.A, ip.IP.String())
			} else {
				doc.AAAA = append(doc.AAAA, ip.IP.String())
			}
		}
	} else {
		doc.Errors["address"] = err.Error()
	}
	if c, err := r.LookupCNAME(ctx, domain); err == nil && strings.TrimSuffix(c, ".") != domain {
		doc.CNAME = strings.TrimSuffix(c, ".")
	} else if err != nil {
		doc.Errors["cname"] = err.Error()
	}
	if mx, err := r.LookupMX(ctx, domain); err == nil {
		for _, m := range mx {
			doc.MX = append(doc.MX, map[string]any{"host": strings.TrimSuffix(m.Host, "."), "pref": m.Pref})
		}
	} else {
		doc.Errors["mx"] = err.Error()
	}
	if ns, err := r.LookupNS(ctx, domain); err == nil {
		for _, n := range ns {
			doc.NS = append(doc.NS, strings.TrimSuffix(n.Host, "."))
		}
	} else {
		doc.Errors["ns"] = err.Error()
	}
	if txt, err := r.LookupTXT(ctx, domain); err == nil {
		doc.TXT = txt
	} else {
		doc.Errors["txt"] = err.Error()
	}
	if len(doc.Errors) == 0 {
		doc.Errors = nil
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	rec, err = s.CaptureEvidence(actor, EvidenceRecord{
		Name: "dns:" + domain, Kind: "dns", MediaType: "application/json", Subject: domain,
	}, b)
	return rec, doc, err
}

// RDAPDomain captures the RDAP registration record for an in-scope domain.
func (s *Store) RDAPDomain(ctx context.Context, actor, domain string) (*FetchResult, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || strings.ContainsAny(domain, " /:@?#") {
		return nil, &Blocked{"rdap_subject", "provide a bare domain name"}
	}
	return s.fetchGuarded(ctx, actor, "https://rdap.org/domain/"+url.PathEscape(domain), domain, true, "rdap")
}

// RDAPIP captures the RDAP network record for an in-scope public IP address.
func (s *Store) RDAPIP(ctx context.Context, actor, ip string) (*FetchResult, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || !IsPublicIP(parsed) {
		return nil, &Blocked{"rdap_subject", "provide a public IP address"}
	}
	return s.fetchGuarded(ctx, actor, "https://rdap.org/ip/"+parsed.String(), parsed.String(), true, "rdap")
}

// CertTransparency captures certificate-transparency records (crt.sh) for an
// in-scope domain. Set includeSubdomains to also list names under it.
func (s *Store) CertTransparency(ctx context.Context, actor, domain string, includeSubdomains bool) (*FetchResult, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || strings.ContainsAny(domain, " /:@?#%") || net.ParseIP(domain) != nil {
		return nil, &Blocked{"ct_subject", "provide a bare domain name"}
	}
	q := domain
	if includeSubdomains {
		q = "%." + domain
	}
	return s.fetchGuarded(ctx, actor, "https://crt.sh/?output=json&q="+url.QueryEscape(q), domain, true, "ct")
}
