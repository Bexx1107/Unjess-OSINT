package osint

import (
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Entity is a selector observed in captured evidence.
type Entity struct {
	ID       string   `json:"id"` // type:value
	Type     string   `json:"type"`
	Value    string   `json:"value"`
	Seed     bool     `json:"seed"`     // an identifier of the target or in a case scope
	Cases    []string `json:"cases"`    // cases where it was observed
	Evidence []string `json:"evidence"` // artifacts it was observed in (sha256)
	Subjects []string `json:"subjects"` // investigated subjects it is linked to
	Degree   int      `json:"degree"`
}

// Relation links two entities; each relation cites the artifact it came from.
type Relation struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"`
	Evidence string `json:"evidence"`
	Case     string `json:"case"`
}

// Graph is the entity-correlation view of a workspace.
type Graph struct {
	Entities  []*Entity  `json:"entities"`
	Relations []Relation `json:"relations"`
	// Shared lists non-seed entities linked to two or more investigated
	// subjects: pivots worth checking, never proof of common control.
	Shared []string `json:"shared"`
	Note   string   `json:"note"`
}

type extraction struct {
	Count     int        `json:"count"`
	Entities  []Entity   `json:"entities"`
	Relations []Relation `json:"relations"`
}

var (
	reEmailIn   = regexp.MustCompile(`[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}`)
	reURLHost   = regexp.MustCompile(`https?://([A-Za-z0-9.\-]{3,253})`)
	reIPv4      = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reBTC       = regexp.MustCompile(`\b(?:bc1[02-9ac-hj-np-z]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b`)
	reETH       = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	reIBANIn    = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b`)
	reTracker   = regexp.MustCompile(`\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,9}|ca-pub-\d{10,20}|pub-\d{14,20}|AW-\d{8,12})\b`)
	reFBPixel   = regexp.MustCompile(`fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]`)
	reVerify    = regexp.MustCompile(`(?i)\b(google-site-verification|facebook-domain-verification|ms|MS|apple-domain-verification|atlassian-domain-verification|stripe-verification)=([A-Za-z0-9_\-]{6,80})`)
	reSPFInclde = regexp.MustCompile(`include:([A-Za-z0-9.\-]+)`)
)

func normDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	d = strings.TrimPrefix(d, "*.")
	return d
}

var noiseHosts = map[string]bool{"www.w3.org": true, "schema.org": true, "w3.org": true, "ogp.me": true, "purl.org": true, "xmlns.com": true}

type collector struct {
	ents map[string]*Entity
	rels []Relation
	seen map[string]bool
	sha  string
	cs   string
}

func (c *collector) ent(typ, val string) string {
	val = strings.TrimSpace(val)
	if val == "" || len(val) > 300 {
		return ""
	}
	switch typ {
	case "domain", "email", "nameserver", "mailserver":
		val = strings.ToLower(normDomain(val))
	}
	id := typ + ":" + val
	e := c.ents[id]
	if e == nil {
		e = &Entity{ID: id, Type: typ, Value: val}
		c.ents[id] = e
	}
	if !contains(e.Evidence, c.sha) {
		e.Evidence = append(e.Evidence, c.sha)
	}
	return id
}

func (c *collector) rel(from, to, kind string) {
	if from == "" || to == "" || from == to {
		return
	}
	k := from + "|" + to + "|" + kind
	if c.seen[k] {
		return
	}
	c.seen[k] = true
	c.rels = append(c.rels, Relation{From: from, To: to, Kind: kind, Evidence: c.sha, Case: c.cs})
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func subjectEntity(c *collector, subject string) string {
	if subject == "" {
		return ""
	}
	t := IdentType(subject)
	switch t {
	case "other":
		return ""
	case "bin":
		t = "card_bin"
	}
	return c.ent(t, subject)
}

// extractArtifact pulls entities and relations from one artifact.
func extractArtifact(c *collector, rec EvidenceRecord, data []byte) {
	subj := subjectEntity(c, rec.Subject)
	if subj == "" && rec.SourceURL != "" {
		if u, err := url.Parse(rec.SourceURL); err == nil && u.Hostname() != "" && rec.Kind == KindWeb {
			subj = c.ent("domain", u.Hostname())
		}
	}
	var doc any
	isJSON := json.Unmarshal(data, &doc) == nil
	switch rec.Kind {
	case KindDNS:
		var d DNSDocument
		if json.Unmarshal(data, &d) == nil {
			dom := c.ent("domain", d.Domain)
			for _, ip := range append(d.A, d.AAAA...) {
				c.rel(dom, c.ent("ip", ip), "resolves_to")
			}
			if d.CNAME != "" {
				c.rel(dom, c.ent("domain", d.CNAME), "cname")
			}
			for _, ns := range d.NS {
				c.rel(dom, c.ent("nameserver", ns), "nameserver")
			}
			for _, mx := range d.MX {
				if h, ok := mx["host"].(string); ok {
					c.rel(dom, c.ent("mailserver", h), "mail_server")
				}
			}
			for _, t := range d.TXT {
				for _, m := range reVerify.FindAllStringSubmatch(t, -1) {
					c.rel(dom, c.ent("site_verification", strings.ToLower(m[1])+"="+m[2]), "verification_token")
				}
				for _, m := range reSPFInclde.FindAllStringSubmatch(t, -1) {
					c.rel(dom, c.ent("domain", m[1]), "spf_include")
				}
			}
		}
		return
	case KindRDAP:
		if m, ok := doc.(map[string]any); ok {
			extractRDAP(c, subj, m)
		}
		return
	case KindCT:
		if arr, ok := doc.([]any); ok {
			for i, it := range arr {
				if i > 2000 {
					break
				}
				m, _ := it.(map[string]any)
				if m == nil {
					continue
				}
				if nv, ok := m["name_value"].(string); ok {
					for _, n := range strings.Split(nv, "\n") {
						if n = normDomain(n); strings.Contains(n, ".") && !strings.Contains(n, "@") {
							c.rel(subj, c.ent("domain", n), "certificate_name")
						}
					}
				}
				if iss, ok := m["issuer_name"].(string); ok {
					c.rel(subj, c.ent("cert_issuer", iss), "certificate_issuer")
				}
			}
		}
		return
	case KindEmail:
		var d EmailDoc
		if json.Unmarshal(data, &d) == nil && d.Email != "" {
			em := c.ent("email", d.Email)
			c.rel(em, c.ent("domain", d.Domain), "mail_domain")
			for _, mx := range d.MX {
				c.rel(c.ent("domain", d.Domain), c.ent("mailserver", mx), "mail_server")
			}
			return
		}
	case KindUsername:
		if m, ok := doc.(map[string]any); ok {
			if ps, ok := m["platforms"].([]any); ok {
				for _, p := range ps {
					pm, _ := p.(map[string]any)
					if pm != nil && pm["account_present"] == true {
						c.rel(subj, c.ent("account", sOf(pm["platform"])+": "+rec.Subject), "account_on")
					}
				}
			}
		}
		return
	case KindBreach:
		extractBreach(c, subj, doc)
		return
	case KindPayment:
		if m, ok := doc.(map[string]any); ok {
			if bc, ok := m["bank_code"].(string); ok && bc != "" {
				c.rel(subj, c.ent("bank", sOf(m["country"])+" "+bc), "bank_code")
			}
			if bank, ok := m["bank"].(map[string]any); ok {
				if n, ok := bank["name"].(string); ok {
					c.rel(subj, c.ent("bank", n), "card_issuer")
				}
			}
			if inst, ok := m["institution_code"].(string); ok && inst != "" {
				c.rel(subj, c.ent("bank", inst+" ("+sOf(m["country"])+")"), "bic_institution")
			}
		}
		return
	case KindCrypto:
		return
	case KindArchive:
		return
	}
	if strings.HasSuffix(rec.Kind, "_meta") && isJSON {
		m, _ := doc.(map[string]any)
		if ra, ok := m["remote_addr"].(string); ok {
			if h, _, err := net.SplitHostPort(ra); err == nil {
				c.rel(subj, c.ent("ip", h), "served_from")
			}
		}
		if t, ok := m["tls"].(map[string]any); ok {
			if iss, ok := t["leaf_issuer"].(string); ok {
				c.rel(subj, c.ent("cert_issuer", iss), "certificate_issuer")
			}
			if names, ok := t["dns_names"].([]any); ok {
				for _, n := range names {
					if s, ok := n.(string); ok {
						c.rel(subj, c.ent("domain", s), "certificate_name")
					}
				}
			}
		}
		if h, ok := m["response_headers"].(map[string]any); ok {
			if sv, ok := h["Server"].([]any); ok && len(sv) > 0 {
				c.rel(subj, c.ent("server", sOf(sv[0])), "server_header")
			}
		}
		return
	}
	// text content (web pages and anything else): bounded regex extraction
	if !utf8.Valid(data[:min(len(data), 4096)]) {
		return
	}
	text := string(data)
	if len(text) > 2<<20 {
		text = text[:2<<20]
	}
	for _, m := range uniq(reEmailIn.FindAllString(text, 200)) {
		if !strings.HasSuffix(strings.ToLower(m), ".png") && !strings.HasSuffix(strings.ToLower(m), ".jpg") {
			c.rel(subj, c.ent("email", m), "mentions")
		}
	}
	for _, m := range uniqSub(reURLHost.FindAllStringSubmatch(text, 500), 1) {
		h := normDomain(m)
		if strings.Contains(h, ".") && !noiseHosts[h] && net.ParseIP(h) == nil {
			c.rel(subj, c.ent("domain", h), "links_to")
		}
	}
	for _, m := range uniq(reTracker.FindAllString(text, 50)) {
		c.rel(subj, c.ent("tracker", m), "uses_tracker")
	}
	for _, m := range uniqSub(reFBPixel.FindAllStringSubmatch(text, 20), 1) {
		c.rel(subj, c.ent("tracker", "fb-pixel-"+m), "uses_tracker")
	}
	for _, m := range uniq(reETH.FindAllString(text, 50)) {
		c.rel(subj, c.ent("eth", m), "mentions")
	}
	for _, m := range uniq(reBTC.FindAllString(text, 50)) {
		if IsBTCAddress(m) {
			c.rel(subj, c.ent("btc", m), "mentions")
		}
	}
	for _, m := range uniq(reIBANIn.FindAllString(text, 50)) {
		if ValidIBAN(m) {
			c.rel(subj, c.ent("iban", CleanIBAN(m)), "mentions")
		}
	}
	for _, m := range uniq(reIPv4.FindAllString(text, 50)) {
		if IsPublicIP(net.ParseIP(m)) {
			c.rel(subj, c.ent("ip", m), "mentions")
		}
	}
}

func extractRDAP(c *collector, subj string, m map[string]any) {
	if subj == "" {
		if n, ok := m["ldhName"].(string); ok {
			subj = c.ent("domain", n)
		}
	}
	if nss, ok := m["nameservers"].([]any); ok {
		for _, ns := range nss {
			if nm, ok := ns.(map[string]any); ok {
				if n, ok := nm["ldhName"].(string); ok {
					c.rel(subj, c.ent("nameserver", n), "nameserver")
				}
			}
		}
	}
	if name, ok := m["name"].(string); ok && m["startAddress"] != nil {
		c.rel(subj, c.ent("network", name), "allocated_to")
	}
	if ents, ok := m["entities"].([]any); ok {
		for _, e := range ents {
			em, _ := e.(map[string]any)
			if em == nil {
				continue
			}
			roles := ""
			if rs, ok := em["roles"].([]any); ok {
				for _, r := range rs {
					roles += " " + strings.ToLower(sOf(r))
				}
			}
			fn, org, email := vcardFields(em["vcardArray"])
			switch {
			case strings.Contains(roles, "registrar") && fn != "":
				c.rel(subj, c.ent("registrar", fn), "registrar")
			case org != "" && !redacted(org):
				c.rel(subj, c.ent("organisation", org), "registrant_org"+roleTag(roles))
			case fn != "" && !redacted(fn):
				c.rel(subj, c.ent("organisation", fn), "contact"+roleTag(roles))
			}
			if email != "" && !redacted(email) {
				c.rel(subj, c.ent("email", email), "rdap_contact")
			}
		}
	}
}

func roleTag(roles string) string {
	roles = strings.TrimSpace(roles)
	if roles == "" {
		return ""
	}
	return "_" + strings.ReplaceAll(roles, " ", "_")
}

func redacted(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "redacted") || strings.Contains(l, "privacy") || strings.Contains(l, "withheld") || strings.Contains(l, "not disclosed") || strings.Contains(l, "proxy")
}

func vcardFields(v any) (fn, org, email string) {
	arr, _ := v.([]any)
	if len(arr) < 2 {
		return
	}
	props, _ := arr[1].([]any)
	for _, p := range props {
		pa, _ := p.([]any)
		if len(pa) < 4 {
			continue
		}
		name, _ := pa[0].(string)
		val, _ := pa[3].(string)
		switch name {
		case "fn":
			fn = val
		case "org":
			org = val
		case "email":
			email = val
		}
	}
	return
}

func extractBreach(c *collector, subj string, doc any) {
	add := func(name string) {
		if name != "" {
			c.rel(subj, c.ent("breach", name), "exposed_in")
		}
	}
	switch d := doc.(type) {
	case []any: // HIBP
		for _, b := range d {
			if m, ok := b.(map[string]any); ok {
				n, _ := m["Name"].(string)
				add(n)
			}
		}
	case map[string]any: // LeakCheck public
		if srcs, ok := d["sources"].([]any); ok {
			for _, s := range srcs {
				if m, ok := s.(map[string]any); ok {
					n, _ := m["name"].(string)
					add(n)
				}
			}
		}
	}
}

func sOf(v any) string {
	s, _ := v.(string)
	return s
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func uniqSub(in [][]string, g int) []string {
	var flat []string
	for _, m := range in {
		if len(m) > g {
			flat = append(flat, m[g])
		}
	}
	return uniq(flat)
}

// extractCase extracts entities from every artifact of a case, cached by the
// number of evidence records.
func extractCase(s *Store, st *State) extraction {
	cache := filepath.Join(s.Dir, "entities.json")
	var ex extraction
	if b, err := os.ReadFile(cache); err == nil && json.Unmarshal(b, &ex) == nil && ex.Count == len(st.Evidence) {
		return ex
	}
	c := &collector{ents: map[string]*Entity{}, seen: map[string]bool{}, cs: st.ID}
	done := map[string]bool{}
	for _, rec := range st.Evidence {
		if done[rec.SHA256] {
			continue
		}
		done[rec.SHA256] = true
		data, err := s.ReadEvidence(rec.SHA256)
		if err != nil {
			continue
		}
		c.sha = rec.SHA256
		extractArtifact(c, rec, data)
	}
	ex = extraction{Count: len(st.Evidence), Relations: c.rels}
	for _, e := range c.ents {
		ex.Entities = append(ex.Entities, *e)
	}
	if b, err := json.Marshal(ex); err == nil {
		_ = os.WriteFile(cache, b, 0o644)
	}
	return ex
}

// BuildGraph correlates entities across every case of a workspace (or one
// case when wsID is empty and caseIDs has one element).
func BuildGraph(home string, caseIDs []string, seeds []string) *Graph {
	g := &Graph{Note: "Entities were extracted automatically from captured artifacts; every link cites its artifact. A shared entity is a pivot to investigate, not evidence of common ownership or control."}
	ents := map[string]*Entity{}
	seedSet := map[string]bool{}
	for _, s := range seeds {
		seedSet[strings.ToLower(strings.TrimSpace(s))] = true
	}
	for _, id := range caseIDs {
		s, err := OpenStore(home, id)
		if err != nil {
			continue
		}
		st, err := s.Load()
		if err != nil {
			continue
		}
		for _, sc := range st.Scope {
			seedSet[strings.ToLower(sc)] = true
		}
		ex := extractCase(s, st)
		for _, e := range ex.Entities {
			cur := ents[e.ID]
			if cur == nil {
				cp := e
				cp.Cases = nil
				cur = &cp
				cur.Evidence = nil
				ents[e.ID] = cur
			}
			if !contains(cur.Cases, id) {
				cur.Cases = append(cur.Cases, id)
			}
			for _, ev := range e.Evidence {
				if !contains(cur.Evidence, ev) {
					cur.Evidence = append(cur.Evidence, ev)
				}
			}
		}
		g.Relations = append(g.Relations, ex.Relations...)
	}
	for _, e := range ents {
		e.Seed = seedSet[strings.ToLower(e.Value)]
	}
	// subjects: seeds directly linked to each entity
	for _, r := range g.Relations {
		a, b := ents[r.From], ents[r.To]
		if a == nil || b == nil {
			continue
		}
		a.Degree++
		b.Degree++
		if a.Seed && !contains(b.Subjects, a.Value) {
			b.Subjects = append(b.Subjects, a.Value)
		}
		if b.Seed && !contains(a.Subjects, b.Value) {
			a.Subjects = append(a.Subjects, b.Value)
		}
	}
	for _, e := range ents {
		g.Entities = append(g.Entities, e)
		if !e.Seed && len(e.Subjects) >= 2 {
			g.Shared = append(g.Shared, e.ID)
		}
	}
	sort.Slice(g.Entities, func(i, j int) bool {
		if g.Entities[i].Seed != g.Entities[j].Seed {
			return g.Entities[i].Seed
		}
		if g.Entities[i].Degree != g.Entities[j].Degree {
			return g.Entities[i].Degree > g.Entities[j].Degree
		}
		return g.Entities[i].ID < g.Entities[j].ID
	})
	sort.Strings(g.Shared)
	if g.Entities == nil {
		g.Entities = []*Entity{}
	}
	if g.Relations == nil {
		g.Relations = []Relation{}
	}
	return g
}
