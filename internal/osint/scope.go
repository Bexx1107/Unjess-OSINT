package osint

import (
	"net"
	"regexp"
	"strings"
)

// Collector kinds. A collector may only run if the approved plan (or next
// checks the investigator chose for a new round) includes a step of that kind.
const (
	KindWeb      = "web"
	KindSearch   = "search"
	KindDNS      = "dns"
	KindRDAP     = "rdap"
	KindCT       = "ct"
	KindArchive  = "archive"
	KindUsername = "username"
	KindEmail    = "email"
	KindBreach   = "breach"
	KindPayment  = "payment"
	KindCrypto   = "crypto"
)

// CollectorKinds lists every collector kind with a short description.
var CollectorKinds = []struct{ Kind, Label string }{
	{KindWeb, "Web page capture"},
	{KindSearch, "Public web search (discover URLs, profiles, mentions)"},
	{KindDNS, "DNS records"},
	{KindRDAP, "Registration (RDAP) for domains and IPs"},
	{KindCT, "Certificate transparency"},
	{KindArchive, "Web archive history (Wayback Machine)"},
	{KindUsername, "Username presence on public platforms"},
	{KindEmail, "Email address: mail domain and public profile"},
	{KindBreach, "Breach exposure (HIBP / LeakCheck)"},
	{KindPayment, "IBAN, BIC and card BIN analysis"},
	{KindCrypto, "Cryptocurrency address activity"},
}

// collectorKindsOf maps a free-text plan collector to the kinds it covers.
func collectorKindsOf(s string) []string {
	s = strings.ToLower(strings.TrimSpace(s))
	var out []string
	add := func(k ...string) { out = append(out, k...) }
	has := func(w ...string) bool {
		for _, x := range w {
			if strings.Contains(s, x) {
				return true
			}
		}
		return false
	}
	if has("web", "page", "url", "site") {
		add(KindWeb)
	}
	if has("search", "dork", "discover", "mention", "google", "duckduckgo", "person", "name", "company") {
		add(KindSearch)
	}
	if has("dns") {
		add(KindDNS)
	}
	if has("rdap", "whois", "registr") {
		add(KindRDAP)
	}
	if s == "ct" || has("cert", "crt", "transparency") {
		add(KindCT)
	}
	if has("archive", "wayback", "history") {
		add(KindArchive)
	}
	if has("user", "handle", "account", "social") {
		add(KindUsername)
	}
	if has("email", "mail") {
		add(KindEmail)
	}
	if has("breach", "leak", "pwn") {
		add(KindBreach)
	}
	if has("payment", "iban", "bic", "swift", "bank", "card", "bin") {
		add(KindPayment)
	}
	if has("crypto", "wallet", "bitcoin", "btc", "eth", "blockchain") {
		add(KindCrypto)
	}
	if has("domain", "infrastructure") {
		add(KindDNS, KindRDAP, KindCT)
	}
	if has("ip", "network", "asn") {
		add(KindRDAP)
	}
	return out
}

// AllowedKinds returns the collector kinds the investigator has approved.
func (st *State) AllowedKinds() map[string]bool {
	m := map[string]bool{}
	for _, steps := range [][]PlanStep{st.Plan, st.ApprovedChecks} {
		for _, p := range steps {
			for _, k := range collectorKindsOf(p.Collector) {
				m[k] = true
			}
		}
	}
	return m
}

// RequireCollector refuses a collector the approved plan does not include.
func (st *State) RequireCollector(kind string) error {
	if k := strings.TrimSuffix(kind, "_meta"); st.AllowedKinds()[k] {
		return nil
	}
	return &Blocked{"collector_not_approved", "the approved plan has no \"" + kind + "\" check; propose it as a next check for the investigator to approve"}
}

var (
	reEmail    = regexp.MustCompile(`^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}$`)
	reUsername = regexp.MustCompile(`^[a-z0-9._\-]{1,40}$`)
)

// IdentType classifies an identifier: email, ip, domain, iban, btc, eth, bin, username.
func IdentType(v string) string {
	v = strings.TrimSpace(v)
	low := strings.ToLower(v)
	switch {
	case reEmail.MatchString(low):
		return "email"
	case net.ParseIP(v) != nil:
		return "ip"
	case IsBTCAddress(v):
		return "btc"
	case IsETHAddress(v):
		return "eth"
	case ValidIBAN(v):
		return "iban"
	case regexp.MustCompile(`^\d{6,8}$`).MatchString(v):
		return "bin"
	case strings.Contains(low, ".") && !strings.ContainsAny(low, " @/"):
		return "domain"
	case reUsername.MatchString(strings.TrimPrefix(low, "@")):
		return "username"
	}
	return "other"
}

// InScope reports whether an identifier is covered by the case scope. Hosts,
// domains and IPs use domain matching; an email is in scope if the address
// itself is listed (its mail domain then is too, for DNS checks); other
// identifiers (usernames, IBANs, wallets, BINs) must be listed exactly.
func InScope(scope []string, ident string) bool {
	id := strings.ToLower(strings.TrimSpace(ident))
	id = strings.TrimPrefix(id, "@")
	if id == "" {
		return false
	}
	norm := strings.ReplaceAll(id, " ", "")
	for _, s := range scope {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "*" || s == "all" || s == "any" || s == id || strings.TrimPrefix(s, "@") == id || strings.ReplaceAll(s, " ", "") == norm {
			return true
		}
	}
	switch IdentType(id) {
	case "domain", "ip":
		if HostInScope(scope, id) {
			return true
		}
		// the mail domain of an in-scope email address
		for _, s := range scope {
			if at := strings.LastIndex(s, "@"); at > 0 && strings.EqualFold(s[at+1:], id) {
				return true
			}
		}
	}
	return false
}
