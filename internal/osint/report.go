package osint

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// reportLimits is printed in every report. It states what the report is not.
const reportLimits = "A valid file hash establishes byte integrity, not the truth of a source or the identity of its author. " +
	"The custody log detects modification relative to a trusted anchor; keep the head hash below somewhere independent. " +
	"This report does not certify legal admissibility, conformance with ISO/IEC 27037 or any investigator's competence. " +
	"Findings are limited to what the cited artifacts show; \"possible\" findings are leads, not conclusions."

// GenerateReport builds the PDF deterministically from the recorded findings.
// No free text is added: every statement in it is a recorded claim, ruling or
// evidence record. It refuses to run if verification fails.
func (s *Store) GenerateReport(actor string) (ReportRecord, error) {
	defer s.lock()()
	var rec ReportRecord
	if err := agent(actor); err != nil {
		return rec, err
	}
	st, err := s.Load()
	if err != nil {
		return rec, err
	}
	if st.Phase != PhaseReport {
		return rec, &Blocked{"phase", "reports are written in the report phase (current phase: " + string(st.Phase) + ")"}
	}
	vr, err := s.Verify(actor, false)
	if err != nil {
		return rec, err
	}
	if !vr.Pass {
		return rec, s.blocked(actor, "verification_failed", "the pack does not verify; run osint_verify and resolve the discrepancies first")
	}

	doc := &pdfDoc{
		title:  "Investigation report - " + st.Title,
		footer: fmt.Sprintf("%s  custody head %s", st.ID, short(st.Head)),
	}
	doc.add(styleH1, "Investigation report")
	doc.add(styleH2, st.Title)
	doc.add(styleSmall, fmt.Sprintf("Case %s    generated %s UTC", st.ID, time.Now().UTC().Format("2006-01-02 15:04:05")))
	doc.add(styleGap, "")

	section := func(h string) { doc.add(styleGap, ""); doc.add(styleH2, h) }

	section("1. Question and basis")
	doc.add(styleBody, "Question: "+st.Question)
	doc.add(styleBody, "Legal basis: "+st.LegalBasis)
	doc.add(styleBody, "Scope: "+strings.Join(st.Scope, ", "))
	doc.add(styleBody, fmt.Sprintf("Plan approved by %s (plan digest %s)", st.ApprovedBy, short(st.PlanDigest)))
	for i, p := range st.Plan {
		doc.add(styleBody, fmt.Sprintf("  %d. [%s] %s  %s", i+1, p.Collector, p.Check, p.Target))
	}

	byStatus := map[string][]Claim{}
	for _, c := range st.LiveClaims() {
		byStatus[c.Status] = append(byStatus[c.Status], c)
	}
	titles := []struct{ key, head string }{
		{StatusSupported, "2. Supported findings"},
		{StatusPossible, "3. Possible matches (leads, not conclusions)"},
		{StatusContradicted, "4. Contradictions"},
		{StatusGap, "5. Gaps"},
	}
	for _, t := range titles {
		section(t.head)
		list := byStatus[t.key]
		if len(list) == 0 {
			doc.add(styleBody, "None recorded.")
			continue
		}
		for _, c := range list {
			tag := ""
			if c.Disputed {
				tag = "  [DISPUTED: an objection to this finding was sustained]"
			}
			doc.add(styleBody, fmt.Sprintf("%s  %s%s", c.ID, c.Text, tag))
			if c.Derivation != "" {
				doc.add(styleSmall, "   Derivation / interpretation: "+c.Derivation)
			}
			if c.Reason != "" {
				doc.add(styleSmall, "   Not established because: "+c.Reason)
			}
			for _, src := range c.Sources {
				name := src.Evidence
				if e, ok := st.FindEvidence(src.Evidence); ok {
					name = e.Name
				}
				doc.add(styleSmall, fmt.Sprintf("   Source: %s  locator %s", name, src.Locator))
				doc.add(styleMono, "     sha256 "+src.Evidence)
				doc.add(styleMono, "     quote  "+oneLine(src.Value, 240))
			}
			doc.add(styleGap, "")
		}
	}

	section("6. Objections and rulings")
	if len(st.Objections) == 0 {
		doc.add(styleBody, "None raised.")
	}
	for _, o := range st.Objections {
		target := "report as a whole"
		if o.ClaimID != "" {
			target = o.ClaimID
		}
		doc.add(styleBody, fmt.Sprintf("%s (%s) against %s, raised by %s", o.ID, o.Stage, target, o.Actor))
		doc.add(styleSmall, "   Objection: "+o.Text)
		doc.add(styleSmall, fmt.Sprintf("   Ruling: %s by %s. %s", o.Ruling, o.RuledBy, o.Rationale))
	}

	section("7. Evidence index")
	ev := append([]EvidenceRecord(nil), st.Evidence...)
	sort.Slice(ev, func(i, j int) bool { return ev[i].Seq < ev[j].Seq })
	for _, e := range ev {
		doc.add(styleBody, fmt.Sprintf("%s  (%s, %d bytes, %s)", e.Name, e.Kind, e.Size, e.MediaType))
		if e.SourceURL != "" {
			doc.add(styleSmall, "   Source URL: "+e.SourceURL)
		}
		doc.add(styleSmall, fmt.Sprintf("   Captured %s by %s (custody entry #%d)", e.CapturedAt, e.Collector, e.Seq))
		doc.add(styleMono, "   sha256 "+e.SHA256)
	}

	section("8. Chain of custody and verification")
	doc.add(styleBody, fmt.Sprintf("Custody log entries at generation: %d", st.Entries))
	doc.add(styleMono, "head   "+st.Head)
	doc.add(styleBody, fmt.Sprintf("Verification: chain %s, bytes %s (%d checked), workflow %s, content %s (%d claims).",
		passWord(vr.Chain.OK), passWord(vr.Bytes.OK), vr.Bytes.Checked, passWord(vr.Workflow.OK), passWord(vr.Content.OK), vr.Content.ClaimsChecked))
	doc.add(styleSmall, "Audit trail structured in line with the intent of ISO/IEC 27037 (identification, collection, acquisition, preservation). This is a description of practice, not a conformance claim.")

	section("9. Limits of this report")
	doc.add(styleSmall, reportLimits)

	data := doc.render()
	n := len(st.Reports) + 1
	file := fmt.Sprintf("%s-report-%d.pdf", st.ID, n)
	path := filepath.Join(s.Dir, "reports", file)
	if err := os.WriteFile(path, data, 0o444); err != nil {
		return rec, err
	}
	sum := HashBytes(data)
	if err := os.WriteFile(path+".sha256", []byte(sum+"  "+file+"\n"), 0o444); err != nil {
		return rec, err
	}
	rec = ReportRecord{File: file, SHA256: sum, ClaimsDigest: ClaimsDigest(st.Claims)}
	if _, err := s.Log.Append(EvReportGenerated, actor, rec); err != nil {
		return rec, err
	}
	return rec, nil
}

func passWord(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > max {
		return string([]rune(s)[:max]) + "..."
	}
	return s
}

// SignReport is the final human gate. It checks that the latest report still
// matches the findings, that the cross-examination covered them, and that every
// objection has a ruling. It then signs and seals the case.
func (s *Store) SignReport(actor, name string) (*State, error) {
	defer s.lock()()
	if err := user(actor); err != nil {
		return nil, err
	}
	st, err := s.Load()
	if err != nil {
		return nil, err
	}
	if st.Phase != PhaseReport {
		return nil, &Blocked{"phase", "signing is only possible in the report phase"}
	}
	if len(st.Reports) == 0 {
		return nil, &Blocked{"no_report", "generate the report first"}
	}
	rep := st.Reports[len(st.Reports)-1]
	if rep.ClaimsDigest != ClaimsDigest(st.Claims) {
		return nil, &Blocked{"report_stale", "findings changed after the report was generated; regenerate it"}
	}
	if !st.ReviewCurrent(StageCrossExam) {
		return nil, &Blocked{"cross_examination_required", "the cross-examination must test the current draft before signing"}
	}
	if open := st.OpenObjections(); len(open) > 0 {
		return nil, &Blocked{"open_objections", fmt.Sprintf("%d objection(s) still need your ruling", len(open))}
	}
	got, err := HashFile(filepath.Join(s.Dir, "reports", rep.File))
	if err != nil || got != rep.SHA256 {
		return nil, &Blocked{"report_bytes", "the report file no longer matches its recorded hash"}
	}
	vr, err := s.Verify(actor, true)
	if err != nil {
		return nil, err
	}
	if !vr.Pass {
		return nil, &Blocked{"verification_failed", "the pack does not verify"}
	}
	signedEv, err := s.Log.Append(EvReportSigned, actor, reportSignedData{File: rep.File, SHA256: rep.SHA256, Name: strings.TrimSpace(name)})
	if err != nil {
		return nil, err
	}
	// Re-derive state with the signing entry included so the manifest covers it.
	events, err := s.Log.Read()
	if err != nil {
		return nil, err
	}
	signedState, err := Replay(events)
	if err != nil {
		return nil, err
	}
	manifest, hash := buildManifest(signedState, rep.SHA256, signedEv.Seq, signedEv.Hash)
	if err := os.WriteFile(filepath.Join(s.Dir, "seal.json"), manifest, 0o444); err != nil {
		return nil, err
	}
	if _, err := s.Log.Append(EvSealed, actor, sealedData{ManifestSHA256: hash, HeadSeq: signedEv.Seq, HeadHash: signedEv.Hash}); err != nil {
		return nil, err
	}
	return s.Load()
}
