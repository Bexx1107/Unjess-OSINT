package osint

import (
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
)

func openTestCase(t *testing.T) *Store {
	t.Helper()
	home := t.TempDir()
	s, err := OpenCase(home, "Test case", "Who operates example.com?", "Authorised due-diligence review under engagement ref 001.", []string{"example.com"}, "user:tester")
	if err != nil {
		t.Fatalf("OpenCase failed: %v", err)
	}
	return s
}

func TestPlanGateBlocksCollectionBeforeApproval(t *testing.T) {
	s := openTestCase(t)

	// 1. Collection must fail before any plan is proposed or approved.
	_, err := s.CaptureEvidence("agent:collector-1", EvidenceRecord{Name: "test.txt", Kind: KindWeb, MediaType: "text/plain"}, []byte("hello"))
	if b, ok := IsBlocked(err); !ok || b.Rule != "plan_not_approved" {
		t.Fatalf("expected plan_not_approved block, got %v", err)
	}

	// 2. Propose a plan; an agent actor must NOT be able to approve it.
	st, err := s.ProposePlan("agent:lead", []PlanStep{{Check: "Check DNS", Collector: "dns", Target: "example.com"}}, nil)
	if err != nil {
		t.Fatalf("ProposePlan failed: %v", err)
	}
	if _, err := s.ApprovePlan("agent:lead", st.PlanDigest, ""); err == nil {
		t.Fatal("agent was allowed to approve the plan")
	}

	// 3. Approving with a stale/wrong digest must fail.
	if _, err := s.ApprovePlan("user:tester", "deadbeef", ""); err == nil {
		t.Fatal("approval with mismatched plan digest succeeded")
	}

	// 4. Human approval with exact digest unlocks collection.
	st, err = s.ApprovePlan("user:tester", st.PlanDigest, "approved")
	if err != nil {
		t.Fatalf("ApprovePlan failed: %v", err)
	}
	if !st.PlanApproved || st.Phase != PhaseCollect {
		t.Fatalf("expected approved collect phase, got approved=%v phase=%s", st.PlanApproved, st.Phase)
	}
	if _, err := s.CaptureEvidence("agent:collector-1", EvidenceRecord{Name: "dns.json", Kind: KindDNS, MediaType: "application/json"}, []byte(`{"domain":"example.com"}`)); err != nil {
		t.Fatalf("CaptureEvidence after approval failed: %v", err)
	}
}

func TestNetworkGuardrailsBlockSSRFAndAllowPublicIPv4(t *testing.T) {
	blockedIPs := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"::1",
		"::ffff:127.0.0.1",
		"fe80::1",
		"fc00::1",
	}
	for _, s := range blockedIPs {
		if IsPublicIP(net.ParseIP(s)) {
			t.Errorf("IsPublicIP(%q) = true, want false", s)
		}
	}

	publicIPs := []string{"91.199.212.73", "172.67.223.164", "207.241.237.3", "1.1.1.1"}
	for _, s := range publicIPs {
		if !IsPublicIP(net.ParseIP(s)) {
			t.Errorf("IsPublicIP(%q) = false, want true", s)
		}
	}

	badURLs := []string{
		"http://127.0.0.1:8080/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://localhost/secret",
		"file:///etc/passwd",
		"https://user:pass@example.com/",
		"https://example.com:22/",
	}
	for _, u := range badURLs {
		if _, err := ValidateURL(u); err == nil {
			t.Errorf("ValidateURL(%q) succeeded, want guardrail block", u)
		}
	}
	if _, err := ValidateURL("https://example.com/about"); err != nil {
		t.Errorf("ValidateURL(public https) failed: %v", err)
	}
}

func TestFakeCitationRejectedAndRealCitationAccepted(t *testing.T) {
	s := openTestCase(t)
	st, err := s.ProposePlan("agent:lead", []PlanStep{{Check: "Capture DNS", Collector: "dns", Target: "example.com"}}, nil)
	if err != nil {
		t.Fatalf("ProposePlan: %v", err)
	}
	if _, err := s.ApprovePlan("user:tester", st.PlanDigest, ""); err != nil {
		t.Fatalf("ApprovePlan: %v", err)
	}

	rec, err := s.CaptureEvidence("agent:collector-1", EvidenceRecord{
		Name: "dns:example.com", Kind: KindDNS, MediaType: "application/json",
	}, []byte(`{"domain":"example.com","ns":["ns1.example.net"]}`))
	if err != nil {
		t.Fatalf("CaptureEvidence: %v", err)
	}

	// Fabricated quote must be rejected.
	_, err = s.AddClaim("agent:collector-1", Claim{
		Text:       "example.com uses Cloudflare nameservers.",
		Status:     StatusSupported,
		Derivation: "Directly from the DNS NS record.",
		Sources:    []Source{{Evidence: rec.SHA256, Locator: "json:/ns/0", Value: "ns1.cloudflare.com"}},
	})
	if b, ok := IsBlocked(err); !ok || b.Rule != "citation_check" {
		t.Fatalf("expected citation_check block for fake quote, got %v", err)
	}

	// Exact quote at the right JSON pointer must be accepted.
	added, err := s.AddClaim("agent:collector-1", Claim{
		Text:       "example.com lists ns1.example.net as a nameserver.",
		Status:     StatusSupported,
		Derivation: "Directly from the captured DNS NS array.",
		Sources:    []Source{{Evidence: rec.SHA256, Locator: "json:/ns/0", Value: "ns1.example.net"}},
	})
	if err != nil {
		t.Fatalf("AddClaim with valid citation failed: %v", err)
	}
	if added.ID != "C-001" {
		t.Fatalf("unexpected claim ID %q", added.ID)
	}
}

func TestCustodyChainTamperDetection(t *testing.T) {
	s := openTestCase(t)
	if _, err := s.ProposePlan("agent:lead", []PlanStep{{Check: "Check DNS", Collector: "dns", Target: "example.com"}}, nil); err != nil {
		t.Fatalf("ProposePlan: %v", err)
	}

	// Chain must verify cleanly before tampering.
	rep := s.Log.VerifyChain(0, "")
	if !rep.OK || rep.Entries != 2 {
		t.Fatalf("expected intact 2-entry chain, got %+v", rep)
	}

	// Tamper with the first entry on disk.
	raw, err := os.ReadFile(s.Log.Path())
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(raw), "Who operates example.com?", "Who operates evil.example?", 1)
	if tampered == string(raw) {
		t.Fatal("failed to mutate log line")
	}
	if err := os.WriteFile(s.Log.Path(), []byte(tampered), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// VerifyChain and Load must both detect the tamper at entry 1.
	bad := s.Log.VerifyChain(0, "")
	if bad.OK || bad.BrokenAt != 1 {
		t.Fatalf("expected tamper detected at entry 1, got %+v", bad)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("Store.Load succeeded on a tampered custody log")
	}
}

func TestPDFEncodesSlovenianDiacritics(t *testing.T) {
	in := "Črnuče, Šiška, Železniki, Domžale, Brnčičeva, Đorđe, Ćirić"
	escaped := pdfEscape(in)
	if strings.Contains(escaped, "?") {
		t.Fatalf("pdfEscape replaced diacritics with '?': %q", escaped)
	}
	doc := &pdfDoc{title: "Poročilo - Črnuče", footer: "Šiška"}
	doc.add(styleH1, in)
	pdf := string(doc.render())
	if !strings.Contains(pdf, "/Ccaron") || !strings.Contains(pdf, "/ccaron") {
		t.Fatal("PDF font dictionary is missing Central European /Differences encoding")
	}
	if strings.Contains(pdf, "?elezniki") || strings.Contains(pdf, "?rnu?e") {
		t.Fatal("PDF content stream still corrupted Slovenian diacritics to '?'")
	}
}

func TestDDGCaptchaDetection(t *testing.T) {
	if !isDDGCaptcha(202, "<html><body>anomaly-modal</body></html>") {
		t.Fatal("expected 202 anomaly-modal to be detected as CAPTCHA")
	}
	if !isDDGCaptcha(200, "<html>Unfortunately, bots use DuckDuckGo too.</html>") {
		t.Fatal("expected bot challenge text to be detected as CAPTCHA")
	}
	if isDDGCaptcha(200, `<html><a class="result__a" href="https://example.com">Example</a></html>`) {
		t.Fatal("normal DuckDuckGo HTML result page falsely flagged as CAPTCHA")
	}
}

func TestPlanLocksCollectorTargetPairs(t *testing.T) {
	home := t.TempDir()
	s, err := OpenCase(home, "Pair lock", "Compare alpha.example and beta.example", "Authorised due-diligence review ref 77.", []string{"alpha.example", "beta.example"}, "user:tester")
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	// Approve DNS only for alpha.example, and Web only for beta.example.
	st, err := s.ProposePlan("agent:lead", []PlanStep{
		{Check: "DNS on alpha", Collector: "dns", Target: "alpha.example"},
		{Check: "Web on beta", Collector: "web", Target: "beta.example"},
	}, nil)
	if err != nil {
		t.Fatalf("ProposePlan: %v", err)
	}
	st, err = s.ApprovePlan("user:tester", st.PlanDigest, "")
	if err != nil {
		t.Fatalf("ApprovePlan: %v", err)
	}

	// Exact pairs must pass.
	if err := st.RequireCollectorTarget(KindDNS, "alpha.example"); err != nil {
		t.Fatalf("expected dns on alpha.example allowed, got %v", err)
	}
	if err := st.RequireCollectorTarget(KindWeb, "beta.example"); err != nil {
		t.Fatalf("expected web on beta.example allowed, got %v", err)
	}

	// Crossed pairs must be blocked even though both domains are in case scope.
	if err := st.RequireCollectorTarget(KindDNS, "beta.example"); err == nil {
		t.Fatal("dns on beta.example should be blocked (only approved for alpha.example)")
	}
	if err := st.RequireCollectorTarget(KindWeb, "alpha.example"); err == nil {
		t.Fatal("web on alpha.example should be blocked (only approved for beta.example)")
	}

	// Loose umbrella "domain" must no longer unlock dns+rdap+ct.
	if got := collectorKindsOf("domain"); len(got) != 0 {
		t.Fatalf("expected loose umbrella 'domain' to unlock nothing, got %v", got)
	}

	// Descriptive target with spaces must NOT bypass the lock for non-search collectors.
	st2, err := OpenCase(t.TempDir(), "No space bypass", "Check alpha.example", "Authorised due-diligence review ref 78.", []string{"alpha.example", "beta.example"}, "user:tester")
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	s2, err := st2.ProposePlan("agent:lead", []PlanStep{{Check: "Check web", Collector: "web", Target: "urls found later"}}, nil)
	if err != nil {
		t.Fatalf("ProposePlan: %v", err)
	}
	s2, _ = st2.ApprovePlan("user:tester", s2.PlanDigest, "")
	if err := s2.RequireCollectorTarget(KindWeb, "beta.example"); err == nil {
		t.Fatal("descriptive target with spaces should not unlock arbitrary hosts without explicit '*'")
	}
}

func TestProviderRedirectAndRDAPAllowlist(t *testing.T) {
	// rdap.org bootstrap redirect to any ccTLD/registrar RDAP endpoint over HTTPS must work.
	fr, _ := url.Parse("https://rdap.nic.fr/domain/example.fr")
	if err := providerRedirectAllowed(KindRDAP, "rdap.org", fr); err != nil {
		t.Fatalf("expected rdap.org -> rdap.nic.fr RDAP redirect allowed, got %v", err)
	}
	cf, _ := url.Parse("https://rdap.cloudflare.com/rdap/v1/domain/example.com")
	if err := providerRedirectAllowed(KindRDAP, "rdap.org", cf); err != nil {
		t.Fatalf("expected rdap.org -> rdap.cloudflare.com RDAP redirect allowed, got %v", err)
	}
	// Non-RDAP path or HTTP downgrade must be blocked.
	evil, _ := url.Parse("https://evil.example/steal")
	if err := providerRedirectAllowed(KindRDAP, "rdap.org", evil); err == nil {
		t.Fatal("rdap.org redirect to non-RDAP path should be blocked")
	}
	// Non-RDAP providers cannot redirect outside ProviderHosts.
	if err := providerRedirectAllowed(KindCT, "crt.sh", fr); err == nil {
		t.Fatal("crt.sh redirect to external host should be blocked")
	}
	// Boundary-aware search matching: "example.com" must NOT match "evil-example.com".
	if containsTerm("evil-example.com passwords", "example.com") {
		t.Fatal("containsTerm matched evil-example.com for example.com")
	}
	if !containsTerm(`"example.com" ceo`, "example.com") {
		t.Fatal("containsTerm failed to match quoted example.com")
	}
	// Empty subject must be rejected by RequireCollectorTarget.
	s := openTestCase(t)
	st, _ := s.ProposePlan("agent:lead", []PlanStep{{Check: "Search", Collector: "search", Target: "https://example.com"}}, nil)
	st, _ = s.ApprovePlan("user:tester", st.PlanDigest, "")
	if err := st.RequireCollectorTarget(KindSearch, ""); err == nil {
		t.Fatal("empty subject should be rejected")
	}
	if err := st.RequireCollectorTarget(KindSearch, "example.com ceo"); err != nil {
		t.Fatalf("URL target normalized search should pass, got %v", err)
	}
	if err := st.RequireCollectorTarget(KindSearch, "evil-example.com ceo"); err == nil {
		t.Fatal("evil-example.com search should be blocked")
	}
}

func TestPDFEscapeNoSlotCollisions(t *testing.T) {
	if pdfEscape("đ") == pdfEscape("¤") {
		t.Fatalf("đ and ¤ collided on the same PDF byte: %q", pdfEscape("đ"))
	}
}
