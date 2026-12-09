package osint

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var caseLocks sync.Map

func (s *Store) lock() func() {
	m, _ := caseLocks.LoadOrStore(s.Dir, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// ErrChainBroken is returned when the custody log fails verification. The
// harness refuses to work on a case whose log has been altered.
var ErrChainBroken = errors.New("custody log failed verification")

// Load verifies the hash chain and derives the case state.
func (s *Store) Load() (*State, error) {
	if rep := s.Log.VerifyChain(0, ""); !rep.OK {
		return nil, fmt.Errorf("%w: %s (entry %d)", ErrChainBroken, rep.Error, rep.BrokenAt)
	}
	events, err := s.Log.Read()
	if err != nil {
		return nil, err
	}
	return Replay(events)
}

func user(actor string) error {
	if !IsUser(actor) {
		return &Blocked{"human_decision_required", "only the user can make this decision; agents may only propose"}
	}
	return nil
}

func agent(actor string) error {
	if IsUser(actor) {
		return nil
	}
	if !strings.HasPrefix(actor, "agent:") || len(actor) <= len("agent:") {
		return &Blocked{"actor", "actor must be user:<name> or agent:<role>"}
	}
	return nil
}

func (s *Store) blocked(actor, rule, detail string) error {
	_, _ = s.Log.Append(EvGuardrailBlocked, actor, map[string]string{"rule": rule, "detail": detail})
	return &Blocked{rule, detail}
}

// ProposePlan records the investigation plan and scope. Any earlier approval is
// invalidated: the user approves exactly what they were shown.
func (s *Store) ProposePlan(actor string, steps []PlanStep, scope []string) (*State, error) {
	defer s.lock()()
	if err := agent(actor); err != nil {
		return nil, err
	}
	st, err := s.Load()
	if err != nil {
		return nil, err
	}
	if st.Phase != PhaseScope {
		return nil, s.blocked(actor, "phase", "the plan can only be changed during the scope phase")
	}
	if len(steps) == 0 {
		return nil, &Blocked{"plan_empty", "a plan needs at least one check"}
	}
	for i, p := range steps {
		if strings.TrimSpace(p.Check) == "" || strings.TrimSpace(p.Collector) == "" || strings.TrimSpace(p.Target) == "" {
			return nil, &Blocked{"plan_step", fmt.Sprintf("step %d needs a check, collector, and target (use \"*\" only for open-target steps)", i+1)}
		}
	}
	scope = NormalizeScope(scope)
	if len(scope) == 0 {
		scope = st.Scope
	}
	if _, err := s.Log.Append(EvPlanProposed, actor, planProposedData{Steps: steps, Scope: scope}); err != nil {
		return nil, err
	}
	return s.Load()
}

// ApprovePlan is the first human gate. Only a user actor can pass it, and the
// digest must match the plan currently on file.
func (s *Store) ApprovePlan(actor, digest, note string) (*State, error) {
	defer s.lock()()
	if err := user(actor); err != nil {
		return nil, err
	}
	st, err := s.Load()
	if err != nil {
		return nil, err
	}
	if st.Phase != PhaseScope || len(st.Plan) == 0 {
		return nil, &Blocked{"plan_approval", "there is no pending plan to approve"}
	}
	if digest != st.PlanDigest {
		return nil, &Blocked{"plan_changed", "the plan changed since it was shown; review it again"}
	}
	if _, err := s.Log.Append(EvPlanApproved, actor, planApprovedData{Digest: digest, Note: note}); err != nil {
		return nil, err
	}
	return s.Load()
}

// RequireCollect is the guard every collector calls before touching the network.
func (st *State) RequireCollect() error {
	if !st.PlanApproved {
		return &Blocked{"plan_not_approved", "collection cannot start until the user approves the investigation plan"}
	}
	if st.Phase != PhaseCollect {
		return &Blocked{"phase", "collection is only permitted in the collect phase (current phase: " + string(st.Phase) + ")"}
	}
	return nil
}

// CaptureEvidence stores bytes content-addressed and read-only and records them
// in the custody log. A hash is never replaced: re-capturing creates a new record.
func (s *Store) CaptureEvidence(actor string, rec EvidenceRecord, data []byte) (EvidenceRecord, error) {
	defer s.lock()()
	if err := agent(actor); err != nil {
		return rec, err
	}
	st, err := s.Load()
	if err != nil {
		return rec, err
	}
	if err := st.RequireCollect(); err != nil {
		return rec, s.blocked(actor, err.(*Blocked).Rule, err.(*Blocked).Detail)
	}
	rec.SHA256 = HashBytes(data)
	rec.Size = len(data)
	if strings.TrimSpace(rec.Name) == "" {
		rec.Name = rec.SHA256[:12]
	}
	path := filepath.Join(s.Dir, "evidence", rec.SHA256)
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, 0o444); err != nil {
			return rec, err
		}
		if err := os.Rename(tmp, path); err != nil {
			return rec, err
		}
		_ = os.Chmod(path, 0o444)
	}
	ev, err := s.Log.Append(EvEvidenceCaptured, actor, rec)
	if err != nil {
		return rec, err
	}
	rec.Collector, rec.Seq, rec.CapturedAt = actor, ev.Seq, ev.Time
	return rec, nil
}

// EvidencePath returns the on-disk path of an artifact.
func (s *Store) EvidencePath(sha string) string {
	if len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" {
		return ""
	}
	return filepath.Join(s.Dir, "evidence", sha)
}

// ReadEvidence loads an artifact and re-checks its hash before returning it.
func (s *Store) ReadEvidence(sha string) ([]byte, error) {
	p := s.EvidencePath(sha)
	if p == "" {
		return nil, fmt.Errorf("invalid evidence hash")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if got := HashBytes(b); got != sha {
		return nil, fmt.Errorf("evidence %s no longer matches its hash (found %s)", sha[:12], got[:12])
	}
	return b, nil
}

// ProposeNextChecks lets the orchestrator suggest at most three follow-ups.
func (s *Store) ProposeNextChecks(actor string, checks []PlanStep) (*State, error) {
	defer s.lock()()
	if err := agent(actor); err != nil {
		return nil, err
	}
	st, err := s.Load()
	if err != nil {
		return nil, err
	}
	if st.Phase != PhaseCollect && st.Phase != PhaseChallenge {
		return nil, &Blocked{"phase", "next checks are proposed during collect or challenge"}
	}
	if len(checks) == 0 || len(checks) > 3 {
		return nil, &Blocked{"next_checks_limit", "propose between one and three next checks"}
	}
	for _, c := range checks {
		if strings.TrimSpace(c.Check) == "" || strings.TrimSpace(c.Collector) == "" || strings.TrimSpace(c.Target) == "" {
			return nil, &Blocked{"plan_step", "each next check needs a check, collector, and target"}
		}
		if t := targetIdent(c.Target); t != "" && !InScope(st.Scope, t) {
			return nil, s.blocked(actor, "out_of_scope", c.Target+" is outside the approved scope; the user must widen scope through a new case or addendum")
		}
	}
	if _, err := s.Log.Append(EvNextChecks, actor, nextChecksData{Checks: checks}); err != nil {
		return nil, err
	}
	return s.Load()
}

// Advance is a human gate that moves the case between phases.
//
//	collect   -> challenge : the user closes collection
//	challenge -> collect   : the user chooses the next checks (new round)
//	challenge -> report    : needs a current opposing-counsel review and no open objections
//	report    -> challenge : send the draft back (findings may then change; the report is regenerated)
func (s *Store) Advance(actor string, to Phase, note string) (*State, error) {
	defer s.lock()()
	if err := user(actor); err != nil {
		return nil, err
	}
	st, err := s.Load()
	if err != nil {
		return nil, err
	}
	if !validTransition(st.Phase, to) {
		return nil, &Blocked{"phase_transition", fmt.Sprintf("cannot move from %s to %s", st.Phase, to)}
	}
	if st.Phase == PhaseCollect && to == PhaseChallenge && len(st.Evidence) == 0 && len(st.LiveClaims()) == 0 {
		return nil, &Blocked{"no_evidence", "nothing has been collected or recorded yet"}
	}
	if st.Phase == PhaseChallenge && to == PhaseReport {
		if !st.ReviewCurrent(StageChallenge) {
			return nil, &Blocked{"opposing_counsel_required", "opposing counsel must review the current findings before a report can be written"}
		}
		if open := st.OpenObjections(); len(open) > 0 {
			return nil, &Blocked{"open_objections", fmt.Sprintf("%d objection(s) still need your ruling", len(open))}
		}
		if len(st.LiveClaims()) == 0 {
			return nil, &Blocked{"no_claims", "there are no findings to report"}
		}
	}
	if _, err := s.Log.Append(EvPhaseAdvanced, actor, phaseAdvancedData{To: to, Note: note}); err != nil {
		return nil, err
	}
	return s.Load()
}

// RaiseObjection is used by the antagonist agents. claimID may be empty to
// object to the report as a whole.
func (s *Store) RaiseObjection(actor, claimID, text string) (Objection, error) {
	defer s.lock()()
	var o Objection
	if err := agent(actor); err != nil {
		return o, err
	}
	st, err := s.Load()
	if err != nil {
		return o, err
	}
	stage := StageChallenge
	switch st.Phase {
	case PhaseChallenge:
	case PhaseReport:
		stage = StageCrossExam
	default:
		return o, &Blocked{"phase", "objections are raised during challenge or report"}
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return o, &Blocked{"objection_text", "an objection needs reasons"}
	}
	if claimID != "" {
		found := false
		for _, c := range st.Claims {
			if c.ID == claimID && !c.Superseded {
				found = true
			}
		}
		if !found {
			return o, &Blocked{"objection_target", "claim " + claimID + " does not exist or was superseded"}
		}
	}
	o = Objection{ID: fmt.Sprintf("O-%03d", len(st.Objections)+1), ClaimID: claimID, Stage: stage, Text: text}
	if _, err := s.Log.Append(EvObjectionRaised, actor, o); err != nil {
		return o, err
	}
	return o, nil
}

// RuleObjection is a human gate. ruling is "sustained" or "overruled".
func (s *Store) RuleObjection(actor, id, ruling, rationale string) (*State, error) {
	defer s.lock()()
	if err := user(actor); err != nil {
		return nil, err
	}
	if ruling != "sustained" && ruling != "overruled" {
		return nil, &Blocked{"ruling", "ruling must be sustained or overruled"}
	}
	if strings.TrimSpace(rationale) == "" {
		return nil, &Blocked{"ruling_rationale", "give a reason for the ruling; it is part of the record"}
	}
	st, err := s.Load()
	if err != nil {
		return nil, err
	}
	found := false
	for _, o := range st.Objections {
		if o.ID == id && o.Open() {
			found = true
		}
	}
	if !found {
		return nil, &Blocked{"objection_target", "objection " + id + " is not open"}
	}
	if _, err := s.Log.Append(EvObjectionRuled, actor, objectionRuledData{ID: id, Ruling: ruling, Rationale: rationale}); err != nil {
		return nil, err
	}
	return s.Load()
}

// CompleteReview records that an antagonist has finished its pass over the
// current findings. Changing a finding afterwards makes the review stale.
func (s *Store) CompleteReview(actor string) (string, error) {
	defer s.lock()()
	if err := agent(actor); err != nil {
		return "", err
	}
	st, err := s.Load()
	if err != nil {
		return "", err
	}
	stage := ""
	switch st.Phase {
	case PhaseChallenge:
		stage = StageChallenge
	case PhaseReport:
		stage = StageCrossExam
	default:
		return "", &Blocked{"phase", "reviews are completed during challenge or report"}
	}
	if _, err := s.Log.Append(EvReviewCompleted, actor, reviewData{Stage: stage, ClaimsDigest: ClaimsDigest(st.Claims)}); err != nil {
		return "", err
	}
	return stage, nil
}

// AddAddendum records a note after the seal. It never alters sealed content.
func (s *Store) AddAddendum(actor, text string) error {
	defer s.lock()()
	if err := agent(actor); err != nil {
		return err
	}
	st, err := s.Load()
	if err != nil {
		return err
	}
	if !st.Sealed {
		return &Blocked{"not_sealed", "addenda are only used after the case is sealed"}
	}
	if strings.TrimSpace(text) == "" {
		return &Blocked{"addendum_text", "addendum text is required"}
	}
	_, err = s.Log.Append(EvAddendum, actor, addendumData{Text: text, SealHash: st.SealHash})
	return err
}

// LogToolCall records an agent tool call. Allowed in every phase, including
// after sealing, because custody logging must never be switched off.
func (s *Store) LogToolCall(actor string, data map[string]any) error {
	_, err := s.Log.Append(EvToolCall, actor, data)
	return err
}

// LogBlocked records a guardrail refusal.
func (s *Store) LogBlocked(actor string, b *Blocked) {
	_, _ = s.Log.Append(EvGuardrailBlocked, actor, b)
}
