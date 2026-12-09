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

// collectorKindsOf maps a plan step's collector field to its canonical kind.
// Only exact canonical kinds and unambiguous single-kind aliases are accepted;
// umbrella terms cannot unlock multiple collectors at once.
func collectorKindsOf(s string) []string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case KindWeb, "webpage", "web_page", "url":
		return []string{KindWeb}
	case KindSearch, "web_search", "duckduckgo":
		return []string{KindSearch}
	case KindDNS:
		return []string{KindDNS}
	case KindRDAP, "whois":
		return []string{KindRDAP}
	case KindCT, "crt.sh", "certificate_transparency", "certificates":
		return []string{KindCT}
	case KindArchive, "wayback":
		return []string{KindArchive}
	case KindUsername, "handle":
		return []string{KindUsername}
	case KindEmail:
		return []string{KindEmail}
	case KindBreach, "hibp", "leakcheck":
		return []string{KindBreach}
	case KindPayment, "iban", "bic", "swift", "bin", "card_bin":
		return []string{KindPayment}
	case KindCrypto, "bitcoin", "btc", "ethereum", "eth", "wallet":
		return []string{KindCrypto}
	}
	return nil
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

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '-' || b == '_'
}

// containsTerm reports whether query contains term on identifier boundaries
// (so "example.com" matches "example.com ceo" or "\"example.com\"", but NOT
// "evil-example.com" or "example.com.attacker.net").
func containsTerm(query, term string) bool {
	q := strings.ToLower(strings.TrimSpace(query))
	t := strings.ToLower(strings.TrimSpace(term))
	if q == "" || t == "" {
		return false
	}
	for off := 0; off < len(q); {
		i := strings.Index(q[off:], t)
		if i < 0 {
			return false
		}
		start := off + i
		end := start + len(t)
		leftOK := start == 0 || !isIdentChar(q[start-1])
		rightOK := end == len(q) || !isIdentChar(q[end])
		if leftOK && rightOK {
			return true
		}
		off = start + 1
	}
	return false
}

// RequireCollectorTarget enforces both that kind is in the approved plan AND
// that subject matches a target approved for that specific collector kind.
// Only an explicit wildcard ("*", "all", "any") defers to the case's scope.
func (st *State) RequireCollectorTarget(kind, subject string) error {
	k := strings.TrimSuffix(kind, "_meta")
	if !st.AllowedKinds()[k] {
		return &Blocked{"collector_not_approved", "the approved plan has no \"" + k + "\" check; propose it as a next check for the investigator to approve"}
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return &Blocked{"empty_subject", "a target subject is required for the \"" + k + "\" collector"}
	}
	var allowedTargets []string
	for _, steps := range [][]PlanStep{st.Plan, st.ApprovedChecks} {
		for _, p := range steps {
			matched := false
			for _, pk := range collectorKindsOf(p.Collector) {
				if pk == k {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			t := strings.TrimSpace(p.Target)
			low := strings.ToLower(t)
			if low == "*" || low == "all" || low == "any" {
				return nil
			}
			if k == KindSearch && t != "" {
				// Normalize URL targets (e.g. "https://example.com" -> "example.com") before boundary match.
				norm := t
				if tid := targetIdent(t); tid != "" {
					norm = tid
				}
				if containsTerm(subject, norm) {
					return nil
				}
				allowedTargets = append(allowedTargets, norm)
				continue
			}
			if tid := targetIdent(t); tid != "" {
				allowedTargets = append(allowedTargets, tid)
			}
		}
	}
	if len(allowedTargets) > 0 && InScope(allowedTargets, subject) {
		return nil
	}
	return &Blocked{"target_not_approved_for_collector", "target " + subject + " was not approved for the \"" + k + "\" collector (approved for " + k + ": " + strings.Join(allowedTargets, ", ") + ")"}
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
