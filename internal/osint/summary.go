package osint

import (
	"fmt"
	"sort"
)

// NextUserDecision states, in plain language, which human gate the case is
// waiting on. Agents relay this text; they cannot pass the gate themselves.
func NextUserDecision(st *State) string {
	switch st.Phase {
	case PhaseScope:
		if len(st.Plan) == 0 {
			return "No plan yet. The lead agent must propose one; then the user approves it."
		}
		return "GATE: the user must approve the investigation plan (scope, legal basis and checks). Collection is locked until then."
	case PhaseCollect:
		return "Collectors are working. When collection is complete the user closes it (gate: close collection) to start the challenge phase."
	case PhaseChallenge:
		if !st.ReviewCurrent(StageChallenge) {
			return "Opposing counsel must review the current findings. The user then rules on each objection (gate: rule on objections) and either chooses the next checks (new collection round) or moves to the report."
		}
		if n := len(st.OpenObjections()); n > 0 {
			return fmt.Sprintf("GATE: %d objection(s) need the user's ruling.", n)
		}
		return "GATE: the user chooses the next checks (another collection round) or moves on to the report."
	case PhaseReport:
		if len(st.Reports) == 0 {
			return "The report must be generated; the cross-examiner then tests the draft."
		}
		if !st.ReviewCurrent(StageCrossExam) {
			return "The cross-examiner must test the current draft."
		}
		if n := len(st.OpenObjections()); n > 0 {
			return fmt.Sprintf("GATE: %d objection(s) need the user's ruling before signing.", n)
		}
		return "GATE: the user signs the report. They are accountable for it."
	case PhaseSigned:
		return "Signed and sealed. Further notes are recorded as addenda."
	}
	return ""
}

// Summary is the compact view of a case used by the osint_status tool and the
// HTTP API.
func Summary(st *State) map[string]any {
	evs := make([]map[string]any, 0, len(st.Evidence))
	for _, e := range st.Evidence {
		evs = append(evs, map[string]any{"sha256": e.SHA256, "name": e.Name, "kind": e.Kind, "size": e.Size, "source_url": e.SourceURL, "subject": e.Subject, "seq": e.Seq, "captured_at": e.CapturedAt, "collector": e.Collector})
	}
	if len(evs) > 200 {
		evs = evs[len(evs)-200:]
	}
	claims := make([]map[string]any, 0)
	for _, c := range st.LiveClaims() {
		claims = append(claims, map[string]any{"id": c.ID, "status": c.Status, "text": c.Text, "sources": c.Sources, "derivation": c.Derivation, "reason": c.Reason, "disputed": c.Disputed, "actor": c.Actor})
	}
	objs := make([]map[string]any, 0)
	for _, o := range st.Objections {
		objs = append(objs, map[string]any{"id": o.ID, "stage": o.Stage, "claim_id": o.ClaimID, "text": o.Text, "ruling": o.Ruling, "rationale": o.Rationale, "actor": o.Actor})
	}
	var kinds []string
	for k := range st.AllowedKinds() {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return map[string]any{
		"case_id": st.ID, "workspace": st.Workspace, "title": st.Title, "question": st.Question, "legal_basis": st.LegalBasis,
		"scope": st.Scope, "phase": st.Phase, "round": st.Round,
		"plan_approved": st.PlanApproved, "approved_by": st.ApprovedBy, "plan_digest": st.PlanDigest, "plan": st.Plan,
		"approved_checks": st.ApprovedChecks, "allowed_kinds": kinds,
		"evidence": evs, "claims": claims, "objections": objs, "open_objections": len(st.OpenObjections()),
		"next_checks_proposed":     st.NextChecks,
		"challenge_review_current": st.ReviewCurrent(StageChallenge),
		"cross_exam_current":       st.ReviewCurrent(StageCrossExam),
		"reports":                  st.Reports, "sealed": st.Sealed, "signed_by": st.SignedBy, "seal_hash": st.SealHash,
		"custody_entries": st.Entries, "custody_head": st.Head, "addenda": st.Addenda,
		"waiting_on_user": NextUserDecision(st),
	}
}
