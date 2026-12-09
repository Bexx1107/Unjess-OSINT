package osint

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// captureDerived stores a document the harness computed itself (offline
// analysis or a DNS answer set), after the same phase, plan and scope checks
// a network collector must pass.
func (s *Store) captureDerived(actor, kind, subject, name string, doc any) (EvidenceRecord, error) {
	var rec EvidenceRecord
	st, err := s.Load()
	if err != nil {
		return rec, err
	}
	if err := st.RequireCollect(); err != nil {
		s.LogBlocked(actor, err.(*Blocked))
		return rec, err
	}
	if err := st.RequireCollectorTarget(kind, subject); err != nil {
		s.LogBlocked(actor, err.(*Blocked))
		return rec, err
	}
	if !InScope(st.Scope, subject) {
		b := &Blocked{"out_of_scope", subject + " is outside the approved scope " + strings.Join(st.Scope, ", ")}
		s.LogBlocked(actor, b)
		return rec, b
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return s.CaptureEvidence(actor, EvidenceRecord{Name: name, Kind: kind, MediaType: "application/json", Subject: subject}, b)
}

func (s *Store) checkSubject(actor, kind, subject string) error {
	st, err := s.Load()
	if err != nil {
		return err
	}
	for _, f := range []func() error{st.RequireCollect, func() error { return st.RequireCollectorTarget(kind, subject) }} {
		if err := f(); err != nil {
			s.LogBlocked(actor, err.(*Blocked))
			return err
		}
	}
	if !InScope(st.Scope, subject) {
		b := &Blocked{"out_of_scope", subject + " is outside the approved scope " + strings.Join(st.Scope, ", ")}
		s.LogBlocked(actor, b)
		return b
	}
	return nil
}

// Wayback captures the Wayback Machine capture index (CDX) for an in-scope
// domain or URL: when pages were archived and how their content changed.
func (s *Store) Wayback(ctx context.Context, actor, target string, limit int) (*FetchResult, error) {
	target = strings.TrimSpace(target)
	host := target
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	host = strings.ToLower(host)
	if host == "" || strings.ContainsAny(host, " @") {
		return nil, &Blocked{"archive_subject", "provide an in-scope domain or URL"}
	}
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	q := url.Values{}
	q.Set("url", target)
	if !strings.Contains(target, "/") {
		q.Set("url", host+"/*")
	}
	q.Set("output", "json")
	q.Set("limit", fmt.Sprint(limit))
	q.Set("fl", "timestamp,original,statuscode,mimetype,digest")
	q.Set("collapse", "digest")
	return s.fetchGuarded(ctx, actor, "https://web.archive.org/cdx/search/cdx?"+q.Encode(), host, true, KindArchive)
}

// Platform is a public username endpoint.
type Platform struct {
	Name    string
	URL     string // %s is replaced with the escaped username
	Profile string
	exists  func(status int, body []byte) bool
}

var platforms = []Platform{
	{"GitHub", "https://api.github.com/users/%s", "https://github.com/%s", func(c int, _ []byte) bool { return c == 200 }},
	{"GitLab", "https://gitlab.com/api/v4/users?username=%s", "https://gitlab.com/%s", func(c int, b []byte) bool {
		return c == 200 && strings.TrimSpace(string(b)) != "[]"
	}},
	{"Reddit", "https://www.reddit.com/user/%s/about.json", "https://www.reddit.com/user/%s", func(c int, _ []byte) bool { return c == 200 }},
	{"Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames=%s", "https://keybase.io/%s", func(c int, b []byte) bool {
		return c == 200 && strings.Contains(string(b), `"them":[{`)
	}},
	{"Hacker News", "https://hacker-news.firebaseio.com/v0/user/%s.json", "https://news.ycombinator.com/user?id=%s", func(c int, b []byte) bool {
		return c == 200 && strings.TrimSpace(string(b)) != "null"
	}},
	{"Docker Hub", "https://hub.docker.com/v2/users/%s/", "https://hub.docker.com/u/%s", func(c int, _ []byte) bool { return c == 200 }},
	{"Chess.com", "https://api.chess.com/pub/player/%s", "https://www.chess.com/member/%s", func(c int, _ []byte) bool { return c == 200 }},
}

// UsernameHit is the per-platform result of a username check.
type UsernameHit struct {
	Platform string `json:"platform"`
	Profile  string `json:"profile_url"`
	Status   int    `json:"http_status"`
	Exists   bool   `json:"account_present"`
	Evidence string `json:"evidence_sha256,omitempty"`
	Error    string `json:"error,omitempty"`
}

// UsernameCheck checks whether a username exists on fixed public platforms.
// Presence of the same handle on two platforms does not show they belong to
// the same person.
func (s *Store) UsernameCheck(ctx context.Context, actor, username string) (EvidenceRecord, []UsernameHit, error) {
	var rec EvidenceRecord
	u := strings.TrimPrefix(strings.TrimSpace(username), "@")
	if !reUsername.MatchString(strings.ToLower(u)) {
		return rec, nil, &Blocked{"username_subject", "a username may contain letters, digits, dot, dash and underscore (max 40)"}
	}
	if err := s.checkSubject(actor, KindUsername, u); err != nil {
		return rec, nil, err
	}
	var hits []UsernameHit
	for _, p := range platforms {
		h := UsernameHit{Platform: p.Name, Profile: fmt.Sprintf(p.Profile, url.PathEscape(u))}
		res, err := s.fetchGuarded(ctx, actor, fmt.Sprintf(p.URL, url.PathEscape(u)), u, true, KindUsername)
		if err != nil {
			h.Error = err.Error()
		} else {
			h.Status, h.Evidence = res.Status, res.Body.SHA256
			if body, err := s.ReadEvidence(res.Body.SHA256); err == nil {
				h.Exists = p.exists(res.Status, body)
			}
		}
		hits = append(hits, h)
	}
	summary := map[string]any{
		"username": u, "checked_at": time.Now().UTC().Format(time.RFC3339), "platforms": hits,
		"note": "account_present is derived from each platform's public API response (cited per platform). The same handle on several platforms does not establish common ownership.",
	}
	rec, err := s.captureDerived(actor, KindUsername, u, "username:"+u, summary)
	return rec, hits, err
}

// EmailDoc is the evidence document for an email-address check.
type EmailDoc struct {
	Email     string            `json:"email"`
	Domain    string            `json:"domain"`
	Syntax    bool              `json:"syntax_valid"`
	MX        []string          `json:"mx,omitempty"`
	SPF       []string          `json:"spf,omitempty"`
	DMARC     []string          `json:"dmarc,omitempty"`
	Gravatar  string            `json:"gravatar_md5"`
	QueriedAt string            `json:"queried_at"`
	Errors    map[string]string `json:"errors,omitempty"`
}

// EmailCheck records the mail domain's MX/SPF/DMARC and captures the public
// Gravatar profile for an in-scope address. It never contacts the mailbox.
func (s *Store) EmailCheck(ctx context.Context, actor, email string) (EvidenceRecord, *EmailDoc, *FetchResult, error) {
	var rec EvidenceRecord
	e := strings.ToLower(strings.TrimSpace(email))
	if !reEmail.MatchString(e) {
		return rec, nil, nil, &Blocked{"email_subject", "provide a valid email address"}
	}
	if err := s.checkSubject(actor, KindEmail, e); err != nil {
		return rec, nil, nil, err
	}
	domain := e[strings.LastIndex(e, "@")+1:]
	sum := md5.Sum([]byte(e))
	doc := &EmailDoc{Email: e, Domain: domain, Syntax: true, Gravatar: hex.EncodeToString(sum[:]), QueriedAt: time.Now().UTC().Format(time.RFC3339Nano), Errors: map[string]string{}}
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r := net.DefaultResolver
	if mx, err := r.LookupMX(c, domain); err == nil {
		for _, m := range mx {
			doc.MX = append(doc.MX, strings.TrimSuffix(m.Host, "."))
		}
	} else {
		doc.Errors["mx"] = err.Error()
	}
	if txt, err := r.LookupTXT(c, domain); err == nil {
		for _, t := range txt {
			if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
				doc.SPF = append(doc.SPF, t)
			}
		}
	} else {
		doc.Errors["spf"] = err.Error()
	}
	if txt, err := r.LookupTXT(c, "_dmarc."+domain); err == nil {
		doc.DMARC = txt
	} else {
		doc.Errors["dmarc"] = err.Error()
	}
	if len(doc.Errors) == 0 {
		doc.Errors = nil
	}
	rec, err := s.captureDerived(actor, KindEmail, e, "email:"+e, doc)
	if err != nil {
		return rec, doc, nil, err
	}
	grav, gerr := s.fetchGuarded(ctx, actor, "https://en.gravatar.com/"+doc.Gravatar+".json", e, true, KindEmail)
	if gerr != nil {
		return rec, doc, nil, nil
	}
	return rec, doc, grav, nil
}

// BreachLookup captures breach exposure. For a domain it lists breaches of
// that site (HIBP, free). For an email it uses HIBP when a key is configured
// and the LeakCheck public API otherwise. Results name breaches and exposed
// data classes; no passwords or breached records are retrieved.
func (s *Store) BreachLookup(ctx context.Context, actor, ident, hibpKey string) (*FetchResult, string, error) {
	id := strings.ToLower(strings.TrimSpace(ident))
	switch IdentType(id) {
	case "domain":
		r, err := s.fetchGuarded(ctx, actor, "https://haveibeenpwned.com/api/v3/breaches?domain="+url.QueryEscape(id), id, true, KindBreach)
		return r, "hibp_domain", err
	case "email":
		if hibpKey != "" {
			r, err := s.fetchGuardedH(ctx, actor, "https://haveibeenpwned.com/api/v3/breachedaccount/"+url.PathEscape(id)+"?truncateResponse=false", id, true, KindBreach, map[string]string{"hibp-api-key": hibpKey})
			return r, "hibp_account", err
		}
		r, err := s.fetchGuarded(ctx, actor, "https://leakcheck.io/api/public?check="+url.QueryEscape(id), id, true, KindBreach)
		return r, "leakcheck_public", err
	}
	return nil, "", &Blocked{"breach_subject", "breach lookups take an email address or a domain"}
}

// PaymentAnalyze analyses an IBAN or BIC offline, or looks up a card BIN
// (issuer prefix, 6-8 digits). Full card numbers are refused.
func (s *Store) PaymentAnalyze(ctx context.Context, actor, value string) (EvidenceRecord, any, *FetchResult, error) {
	var rec EvidenceRecord
	v := strings.TrimSpace(value)
	digits := regexp.MustCompile(`[\s-]`).ReplaceAllString(v, "")
	if regexp.MustCompile(`^\d{9,19}$`).MatchString(digits) {
		b := &Blocked{"card_number_refused", "full or partial card numbers beyond the 8-digit BIN are not collected; give only the BIN (first 6-8 digits)"}
		s.LogBlocked(actor, b)
		return rec, nil, nil, b
	}
	if regexp.MustCompile(`^\d{6,8}$`).MatchString(digits) {
		if err := s.checkSubject(actor, KindPayment, digits); err != nil {
			return rec, nil, nil, err
		}
		r, err := s.fetchGuardedH(ctx, actor, "https://lookup.binlist.net/"+digits, digits, true, KindPayment, map[string]string{"Accept-Version": "3"})
		return rec, map[string]any{"bin": digits}, r, err
	}
	if ValidIBAN(v) || regexp.MustCompile(`^[A-Za-z]{2}\d{2}`).MatchString(strings.ReplaceAll(v, " ", "")) && len(CleanIBAN(v)) >= 15 {
		info := AnalyzeIBAN(v)
		rec, err := s.captureDerived(actor, KindPayment, info.IBAN, "iban:"+info.IBAN, info)
		return rec, info, nil, err
	}
	info := AnalyzeBIC(v)
	if !info.Valid {
		return rec, nil, nil, &Blocked{"payment_subject", "provide an IBAN, a BIC/SWIFT code or a card BIN (6-8 digits)"}
	}
	rec, err := s.captureDerived(actor, KindPayment, info.BIC, "bic:"+info.BIC, info)
	return rec, info, nil, err
}

// CryptoAddress captures public on-chain activity for a Bitcoin or Ethereum
// address. Activity does not identify the holder.
func (s *Store) CryptoAddress(ctx context.Context, actor, addr string) (*FetchResult, string, error) {
	a := strings.TrimSpace(addr)
	switch {
	case IsBTCAddress(a):
		r, err := s.fetchGuarded(ctx, actor, "https://blockstream.info/api/address/"+url.PathEscape(a), a, true, KindCrypto)
		return r, "bitcoin", err
	case IsETHAddress(a):
		r, err := s.fetchGuarded(ctx, actor, "https://eth.blockscout.com/api/v2/addresses/"+url.PathEscape(a), a, true, KindCrypto)
		return r, "ethereum", err
	}
	return nil, "", &Blocked{"crypto_subject", "provide a valid Bitcoin or Ethereum address"}
}

// SearchHit is one parsed public web search result.
type SearchHit struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
}

// SearchDoc is the structured evidence artifact written by WebSearch.
type SearchDoc struct {
	Query     string      `json:"query"`
	Engine    string      `json:"engine"`
	QueriedAt string      `json:"queried_at"`
	RawSHA256 string      `json:"raw_html_sha256"`
	Results   []SearchHit `json:"results"`
	Note      string      `json:"note"`
}

var (
	reDDGLink = regexp.MustCompile(`(?is)<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>`)
	reDDGSnip = regexp.MustCompile(`(?is)class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div|span)>`)
	reTags    = regexp.MustCompile(`<[^>]+>`)
)

func stripTags(s string) string {
	return strings.TrimSpace(strings.Join(strings.Fields(html.UnescapeString(reTags.ReplaceAllString(s, " "))), " "))
}

func unwrapDDGURL(raw string) string {
	raw = html.UnescapeString(raw)
	if u, err := url.Parse(raw); err == nil {
		if uddg := u.Query().Get("uddg"); uddg != "" {
			return uddg
		}
	}
	return raw
}

func isRDAPPath(p string) bool {
	p = strings.ToLower(p)
	return strings.Contains(p, "/domain/") || strings.Contains(p, "/ip/") ||
		strings.Contains(p, "/autnum/") || strings.Contains(p, "/entity/") ||
		strings.Contains(p, "/rdap/")
}

// providerRedirectAllowed validates a redirect hop for a fixed provider query.
// Non-RDAP providers may only redirect within ProviderHosts. For RDAP, the
// IANA bootstrap server (rdap.org) legitimately redirects over HTTPS to any
// authoritative ccTLD/registrar RDAP endpoint whose path is an RDAP resource
// (private/loopback/metadata IPs are still blocked by ValidateURL + publicControl).
func providerRedirectAllowed(kind, originHost string, next *url.URL) error {
	nh := strings.ToLower(next.Hostname())
	if ProviderHosts[nh] {
		return nil
	}
	if kind == KindRDAP && (originHost == "rdap.org" || ProviderHosts[originHost]) &&
		next.Scheme == "https" && isRDAPPath(next.Path) {
		return nil
	}
	return &Blocked{"provider_redirect", "provider redirect to " + nh + " is not an approved provider endpoint"}
}

func isDDGCaptcha(status int, page string) bool {
	if status == 202 || status == 403 || status == 429 {
		return true
	}
	low := strings.ToLower(page)
	return strings.Contains(low, "anomaly-modal") ||
		strings.Contains(low, "bots use duckduckgo") ||
		strings.Contains(low, "challenge-form") ||
		strings.Contains(low, "please complete the following challenge")
}

// WebSearch runs a passive DuckDuckGo HTML search for a query and stores both
// the raw HTML and the parsed results JSON as hashed evidence.
func (s *Store) WebSearch(ctx context.Context, actor, query string, maxResults int) (EvidenceRecord, *SearchDoc, error) {
	var rec EvidenceRecord
	q := strings.TrimSpace(query)
	if q == "" {
		return rec, nil, &Blocked{"search_query", "a search query is required"}
	}
	if maxResults <= 0 || maxResults > 20 {
		maxResults = 10
	}
	st, err := s.Load()
	if err != nil {
		return rec, nil, err
	}
	if err := st.RequireCollect(); err != nil {
		s.LogBlocked(actor, err.(*Blocked))
		return rec, nil, err
	}
	if err := st.RequireCollectorTarget(KindSearch, q); err != nil {
		s.LogBlocked(actor, err.(*Blocked))
		return rec, nil, err
	}
	// Open scope (* / all) allows any query; otherwise the query must reference an in-scope item on identifier boundaries.
	okScope := HostInScope(st.Scope, "any.invalid")
	matchedScope := q
	if !okScope {
		for _, sc := range st.Scope {
			if sc != "" && containsTerm(q, sc) {
				okScope = true
				matchedScope = sc
				break
			}
		}
	}
	if !okScope {
		b := &Blocked{"out_of_scope", "search query must reference an in-scope target (" + strings.Join(st.Scope, ", ") + ") unless open scope is approved"}
		s.LogBlocked(actor, b)
		return rec, nil, b
	}
	res, err := s.fetchGuarded(ctx, actor, "https://html.duckduckgo.com/html/?q="+url.QueryEscape(q), matchedScope, true, KindSearch)
	if err != nil {
		return rec, nil, err
	}
	rawBytes, err := s.ReadEvidence(res.Body.SHA256)
	if err != nil {
		return rec, nil, err
	}
	page := string(rawBytes)
	if isDDGCaptcha(res.Status, page) {
		b := &Blocked{"search_captcha", "DuckDuckGo returned a bot/CAPTCHA challenge (HTTP " + fmt.Sprint(res.Status) + "); record as a gap — never bypass CAPTCHAs"}
		s.LogBlocked(actor, b)
		return rec, nil, b
	}
	links := reDDGLink.FindAllStringSubmatch(page, maxResults)
	snips := reDDGSnip.FindAllStringSubmatch(page, maxResults)
	var hits []SearchHit
	for i, m := range links {
		sn := ""
		if i < len(snips) {
			sn = stripTags(snips[i][1])
		}
		hits = append(hits, SearchHit{
			Title:   stripTags(m[2]),
			URL:     unwrapDDGURL(m[1]),
			Snippet: sn,
		})
	}
	doc := &SearchDoc{
		Query: q, Engine: "DuckDuckGo HTML", QueriedAt: time.Now().UTC().Format(time.RFC3339Nano),
		RawSHA256: res.Body.SHA256, Results: hits,
		Note: "Search snippets are search-engine excerpts, not primary sources. Follow up on key URLs with osint_fetch where in scope.",
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	rec, err = s.CaptureEvidence(actor, EvidenceRecord{
		Name: "search:" + q, Kind: KindSearch, MediaType: "application/json", Subject: matchedScope,
	}, b)
	return rec, doc, err
}
