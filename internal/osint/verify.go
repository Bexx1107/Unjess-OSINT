package osint

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// VerifyReport separates the layers of assurance. A pass in one layer says
// nothing about the others: byte integrity is not workflow compliance, and
// neither proves the content is true.
type VerifyReport struct {
	CaseID   string      `json:"case_id"`
	Chain    ChainReport `json:"chain"`
	Bytes    BytesReport `json:"bytes"`
	Workflow WorkflowRep `json:"workflow"`
	Content  ContentRep  `json:"content"`
	Seal     SealReport  `json:"seal"`
	Pass     bool        `json:"pass"`
}

// BytesReport covers byte integrity of artifacts and report files.
type BytesReport struct {
	Checked    int      `json:"checked"`
	Mismatches []string `json:"mismatches,omitempty"`
	Missing    []string `json:"missing,omitempty"`
	OK         bool     `json:"ok"`
}

// WorkflowRep covers whether the human gates and ordering rules were honoured.
type WorkflowRep struct {
	Violations []string `json:"violations,omitempty"`
	OK         bool     `json:"ok"`
}

// ContentRep re-checks that every live citation still resolves to its quote.
type ContentRep struct {
	ClaimsChecked int      `json:"claims_checked"`
	Failures      []string `json:"failures,omitempty"`
	Unsupported   []string `json:"unsupported,omitempty"`
	OK            bool     `json:"ok"`
}

// SealReport is only meaningful when the case is sealed.
type SealReport struct {
	Sealed bool   `json:"sealed"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

// Verify checks the whole pack without re-collecting anything. It never
// repairs: a mismatch is reported with both digests.
func (s *Store) Verify(actor string, record bool) (*VerifyReport, error) {
	rep := &VerifyReport{}
	rep.Chain = s.Log.VerifyChain(0, "")
	if !rep.Chain.OK {
		if record {
			_, _ = s.Log.Append(EvVerification, actor, map[string]any{"pass": false, "chain_error": rep.Chain.Error})
		}
		return rep, nil
	}
	events, err := s.Log.Read()
	if err != nil {
		return nil, err
	}
	st, err := Replay(events)
	if err != nil {
		return nil, err
	}
	rep.CaseID = st.ID

	// byte integrity
	seen := map[string]bool{}
	for _, e := range st.Evidence {
		if seen[e.SHA256] {
			continue
		}
		seen[e.SHA256] = true
		rep.Bytes.Checked++
		got, err := HashFile(s.EvidencePath(e.SHA256))
		switch {
		case err != nil:
			rep.Bytes.Missing = append(rep.Bytes.Missing, fmt.Sprintf("%s (%s)", e.Name, short(e.SHA256)))
		case got != e.SHA256:
			rep.Bytes.Mismatches = append(rep.Bytes.Mismatches, fmt.Sprintf("%s: expected %s, observed %s", e.Name, e.SHA256, got))
		}
	}
	for _, r := range st.Reports {
		rep.Bytes.Checked++
		got, err := HashFile(filepath.Join(s.Dir, "reports", r.File))
		switch {
		case err != nil:
			rep.Bytes.Missing = append(rep.Bytes.Missing, r.File)
		case got != r.SHA256:
			rep.Bytes.Mismatches = append(rep.Bytes.Mismatches, fmt.Sprintf("%s: expected %s, observed %s", r.File, r.SHA256, got))
		}
	}
	rep.Bytes.OK = len(rep.Bytes.Mismatches) == 0 && len(rep.Bytes.Missing) == 0

	// workflow
	rep.Workflow.Violations = workflowViolations(events)
	rep.Workflow.OK = len(rep.Workflow.Violations) == 0

	// content
	for _, c := range st.LiveClaims() {
		rep.Content.ClaimsChecked++
		if (c.Status == StatusSupported || c.Status == StatusContradicted) && len(c.Sources) == 0 {
			rep.Content.Unsupported = append(rep.Content.Unsupported, c.ID)
		}
		for _, src := range c.Sources {
			if err := s.CheckSource(src, st); err != nil {
				rep.Content.Failures = append(rep.Content.Failures, fmt.Sprintf("%s: %v", c.ID, err))
			}
		}
	}
	rep.Content.OK = len(rep.Content.Failures) == 0 && len(rep.Content.Unsupported) == 0

	// seal
	rep.Seal.Sealed = st.Sealed
	rep.Seal.OK = true
	if st.Sealed {
		rep.Seal.OK, rep.Seal.Error = s.checkSeal(events)
	}

	rep.Pass = rep.Chain.OK && rep.Bytes.OK && rep.Workflow.OK && rep.Content.OK && rep.Seal.OK
	if record {
		_, _ = s.Log.Append(EvVerification, actor, map[string]any{
			"pass": rep.Pass, "chain": rep.Chain.OK, "bytes": rep.Bytes.OK,
			"workflow": rep.Workflow.OK, "content": rep.Content.OK, "seal": rep.Seal.OK,
			"head_checked": rep.Chain.Head, "entries_checked": rep.Chain.Entries,
		})
	}
	return rep, nil
}

// workflowViolations replays the log event by event and flags anything that
// happened out of order, for example collection before plan approval.
func workflowViolations(events []Event) []string {
	var v []string
	for i, ev := range events {
		switch ev.Type {
		case EvPlanApproved, EvPhaseAdvanced, EvObjectionRuled, EvReportSigned:
			if !IsUser(ev.Actor) {
				v = append(v, fmt.Sprintf("#%d %s was recorded by %q, not a user", ev.Seq, ev.Type, ev.Actor))
			}
		}
		if i == 0 {
			continue
		}
		switch ev.Type {
		case EvEvidenceCaptured, EvReportGenerated, EvReportSigned, EvPhaseAdvanced:
		default:
			continue
		}
		before, err := Replay(events[:i])
		if err != nil {
			continue
		}
		switch ev.Type {
		case EvEvidenceCaptured:
			if !before.PlanApproved || before.Phase != PhaseCollect {
				v = append(v, fmt.Sprintf("#%d evidence captured outside an approved collect phase", ev.Seq))
			}
		case EvReportGenerated, EvReportSigned:
			if before.Phase != PhaseReport {
				v = append(v, fmt.Sprintf("#%d %s outside the report phase", ev.Seq, ev.Type))
			}
			if ev.Type == EvReportSigned {
				if !before.ReviewCurrent(StageCrossExam) {
					v = append(v, fmt.Sprintf("#%d report signed without a current cross-examination", ev.Seq))
				}
				if n := len(before.OpenObjections()); n > 0 {
					v = append(v, fmt.Sprintf("#%d report signed with %d open objection(s)", ev.Seq, n))
				}
			}
		case EvPhaseAdvanced:
			var d phaseAdvancedData
			if json.Unmarshal(ev.Data, &d) == nil && before.Phase == PhaseChallenge && d.To == PhaseReport {
				if !before.ReviewCurrent(StageChallenge) {
					v = append(v, fmt.Sprintf("#%d moved to report without a current opposing-counsel review", ev.Seq))
				}
				if n := len(before.OpenObjections()); n > 0 {
					v = append(v, fmt.Sprintf("#%d moved to report with %d open objection(s)", ev.Seq, n))
				}
			}
		}
	}
	return v
}

// sealManifest is hashed at signing time. Changing any listed fact changes the
// seal hash.
type sealManifest struct {
	CaseID       string   `json:"case_id"`
	Question     string   `json:"question"`
	LegalBasis   string   `json:"legal_basis"`
	Scope        []string `json:"scope"`
	PlanDigest   string   `json:"plan_digest"`
	Evidence     []string `json:"evidence"`
	ClaimsDigest string   `json:"claims_digest"`
	ReportSHA256 string   `json:"report_sha256"`
	HeadSeq      uint64   `json:"head_seq"`
	HeadHash     string   `json:"head_hash"`
}

func buildManifest(st *State, reportSHA string, headSeq uint64, headHash string) ([]byte, string) {
	set := map[string]bool{}
	for _, e := range st.Evidence {
		set[e.SHA256] = true
	}
	var ev []string
	for h := range set {
		ev = append(ev, h)
	}
	sort.Strings(ev)
	scope := append([]string(nil), st.Scope...)
	sort.Strings(scope)
	m := sealManifest{
		CaseID: st.ID, Question: st.Question, LegalBasis: st.LegalBasis, Scope: scope,
		PlanDigest: st.PlanDigest, Evidence: ev, ClaimsDigest: ClaimsDigest(st.Claims),
		ReportSHA256: reportSHA, HeadSeq: headSeq, HeadHash: headHash,
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return b, HashBytes(b)
}

// checkSeal rebuilds the manifest from the log up to the signing entry and
// compares it with the sealed hash and the seal.json on disk.
func (s *Store) checkSeal(events []Event) (bool, string) {
	var signIdx = -1
	var sealEv Event
	for i, ev := range events {
		if ev.Type == EvReportSigned {
			signIdx = i
		}
		if ev.Type == EvSealed {
			sealEv = ev
		}
	}
	if signIdx < 0 || sealEv.Seq == 0 {
		return false, "sealed case has no signing or seal entry"
	}
	var d sealedData
	if err := json.Unmarshal(sealEv.Data, &d); err != nil {
		return false, err.Error()
	}
	var signed reportSignedData
	if err := json.Unmarshal(events[signIdx].Data, &signed); err != nil {
		return false, err.Error()
	}
	st, err := Replay(events[:signIdx+1])
	if err != nil {
		return false, err.Error()
	}
	_, hash := buildManifest(st, signed.SHA256, events[signIdx].Seq, events[signIdx].Hash)
	if hash != d.ManifestSHA256 {
		return false, "recomputed seal manifest does not match the sealed hash"
	}
	disk, err := os.ReadFile(filepath.Join(s.Dir, "seal.json"))
	if err != nil {
		return false, "seal.json is missing"
	}
	if HashBytes(disk) != d.ManifestSHA256 {
		return false, "seal.json on disk does not match the sealed hash"
	}
	return true, ""
}
