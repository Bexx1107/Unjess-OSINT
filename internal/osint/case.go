package osint

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Phase is a stage of the investigation workflow.
type Phase string

const (
	PhaseScope     Phase = "scope"
	PhaseCollect   Phase = "collect"
	PhaseChallenge Phase = "challenge"
	PhaseReport    Phase = "report"
	PhaseSigned    Phase = "signed"
)

// Claim statuses. Findings of different strength are never merged.
const (
	StatusSupported    = "supported"
	StatusPossible     = "possible"
	StatusContradicted = "contradicted"
	StatusGap          = "gap"
)

// Review stages.
const (
	StageChallenge = "challenge"
	StageCrossExam = "cross_exam"
)

// Event types.
const (
	EvCaseOpened       = "case_opened"
	EvPlanProposed     = "plan_proposed"
	EvPlanApproved     = "plan_approved"
	EvEvidenceCaptured = "evidence_captured"
	EvClaimAdded       = "claim_added"
	EvNextChecks       = "next_checks_proposed"
	EvPhaseAdvanced    = "phase_advanced"
	EvObjectionRaised  = "objection_raised"
	EvObjectionRuled   = "objection_ruled"
	EvReviewCompleted  = "review_completed"
	EvReportGenerated  = "report_generated"
	EvReportSigned     = "report_signed"
	EvSealed           = "sealed"
	EvAddendum         = "addendum_added"
	EvToolCall         = "tool_call"
	EvGuardrailBlocked = "guardrail_blocked"
	EvVerification     = "verification_run"
)

// ActorUser prefixes the actor of every human decision. Gate events from any
// other actor are ignored when state is derived.
const ActorUser = "user:"

// IsUser reports whether actor is a human actor.
func IsUser(actor string) bool {
	return strings.HasPrefix(actor, ActorUser) && len(actor) > len(ActorUser)
}

// PlanStep is one check in the investigation plan.
type PlanStep struct {
	Check     string `json:"check"`
	Collector string `json:"collector"`
	Target    string `json:"target"`
}

// EvidenceRecord describes one captured artifact.
type EvidenceRecord struct {
	SHA256     string          `json:"sha256"`
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	MediaType  string          `json:"media_type"`
	Size       int             `json:"size"`
	SourceURL  string          `json:"source_url,omitempty"`
	Subject    string          `json:"subject,omitempty"`
	Collector  string          `json:"collector"`
	Meta       json.RawMessage `json:"meta,omitempty"`
	CapturedAt string          `json:"captured_at"`
	Seq        uint64          `json:"seq"`
}

// Source locates the support for a claim inside a captured artifact.
type Source struct {
	Evidence string `json:"evidence"` // SHA-256 of the artifact
	Locator  string `json:"locator"`  // json:/pointer, lines:a-b or bytes:a-b
	Value    string `json:"value"`    // the exact text found at the locator
}

// Claim is a typed statement about the evidence.
type Claim struct {
	ID         string   `json:"id"`
	Text       string   `json:"text"`
	Status     string   `json:"status"`
	Sources    []Source `json:"sources,omitempty"`
	Derivation string   `json:"derivation,omitempty"` // how the text follows from the values; interpretation is labelled
	Reason     string   `json:"reason,omitempty"`     // required for gaps
	Supersedes string   `json:"supersedes,omitempty"`
	Superseded bool     `json:"superseded,omitempty"`
	Disputed   bool     `json:"disputed,omitempty"`
	Actor      string   `json:"actor"`
	Time       string   `json:"time"`
	Seq        uint64   `json:"seq"`
}

// Objection is raised by an antagonist agent and ruled on by the user.
type Objection struct {
	ID        string `json:"id"`
	ClaimID   string `json:"claim_id,omitempty"` // empty = the report as a whole
	Stage     string `json:"stage"`
	Text      string `json:"text"`
	Actor     string `json:"actor"`
	Time      string `json:"time"`
	Ruling    string `json:"ruling,omitempty"` // sustained | overruled
	Rationale string `json:"rationale,omitempty"`
	RuledBy   string `json:"ruled_by,omitempty"`
	Seq       uint64 `json:"seq"`
}

// Open reports whether the objection still awaits a ruling.
func (o Objection) Open() bool { return o.Ruling == "" }

// ReportRecord describes a generated report file.
type ReportRecord struct {
	File         string `json:"file"`
	SHA256       string `json:"sha256"`
	ClaimsDigest string `json:"claims_digest"`
	Time         string `json:"time"`
	Seq          uint64 `json:"seq"`
}

// Review records that an antagonist finished a stage.
type Review struct {
	Stage        string `json:"stage"`
	ClaimsDigest string `json:"claims_digest"`
	Actor        string `json:"actor"`
	Seq          uint64 `json:"seq"`
}

// Addendum is a post-seal note linked to the seal.
type Addendum struct {
	Text     string `json:"text"`
	Actor    string `json:"actor"`
	Time     string `json:"time"`
	SealHash string `json:"seal_hash"`
}

// State is a case as derived by replaying its custody log.
type State struct {
	ID           string     `json:"id"`
	Workspace    string     `json:"workspace"`
	Title        string     `json:"title"`
	Question     string     `json:"question"`
	LegalBasis   string     `json:"legal_basis"`
	OpenedBy     string     `json:"opened_by"`
	Scope        []string   `json:"scope"`
	Plan         []PlanStep `json:"plan"`
	PlanDigest   string     `json:"plan_digest"`
	PlanApproved bool       `json:"plan_approved"`
	// ApprovedChecks are next checks the user chose when starting a new round.
	ApprovedChecks []PlanStep       `json:"approved_checks"`
	ApprovedBy     string           `json:"approved_by,omitempty"`
	Phase          Phase            `json:"phase"`
	Round          int              `json:"round"`
	Evidence       []EvidenceRecord `json:"evidence"`
	Claims         []Claim          `json:"claims"`
	Objections     []Objection      `json:"objections"`
	Reviews        []Review         `json:"reviews"`
	NextChecks     []PlanStep       `json:"next_checks"`
	Reports        []ReportRecord   `json:"reports"`
	Addenda        []Addendum       `json:"addenda"`
	Sealed         bool             `json:"sealed"`
	SealHash       string           `json:"seal_hash,omitempty"`
	SignedBy       string           `json:"signed_by,omitempty"`
	Entries        int              `json:"entries"`
	Head           string           `json:"head"`
}

// PlanDigestOf binds an approval to exactly the scope, legal basis and steps
// the user was shown.
func PlanDigestOf(legalBasis string, scope []string, steps []PlanStep) string {
	s := append([]string(nil), scope...)
	sort.Strings(s)
	b, _ := json.Marshal(struct {
		L string     `json:"l"`
		S []string   `json:"s"`
		P []PlanStep `json:"p"`
	}{legalBasis, s, steps})
	return HashBytes(b)
}

// ClaimsDigest summarises the set of live claims so reviews and reports can be
// tied to the exact findings they covered.
func ClaimsDigest(claims []Claim) string {
	var parts []string
	for _, c := range claims {
		if c.Superseded {
			continue
		}
		b, _ := json.Marshal(struct {
			ID, Text, Status string
			Sources          []Source
		}{c.ID, c.Text, c.Status, c.Sources})
		parts = append(parts, HashBytes(b))
	}
	sort.Strings(parts)
	return HashBytes([]byte(strings.Join(parts, "\n")))
}

// OpenObjections returns objections still awaiting a ruling.
func (s *State) OpenObjections() []Objection {
	var out []Objection
	for _, o := range s.Objections {
		if o.Open() {
			out = append(out, o)
		}
	}
	return out
}

// ReviewCurrent reports whether stage has a review covering today's claims.
func (s *State) ReviewCurrent(stage string) bool {
	d := ClaimsDigest(s.Claims)
	for i := len(s.Reviews) - 1; i >= 0; i-- {
		if s.Reviews[i].Stage == stage {
			return s.Reviews[i].ClaimsDigest == d
		}
	}
	return false
}

// LiveClaims returns claims that have not been superseded.
func (s *State) LiveClaims() []Claim {
	var out []Claim
	for _, c := range s.Claims {
		if !c.Superseded {
			out = append(out, c)
		}
	}
	return out
}

// FindEvidence returns the record with the given hash.
func (s *State) FindEvidence(sha string) (EvidenceRecord, bool) {
	for _, e := range s.Evidence {
		if e.SHA256 == sha {
			return e, true
		}
	}
	return EvidenceRecord{}, false
}

// event payloads ---------------------------------------------------------

type caseOpenedData struct {
	ID         string   `json:"id"`
	Workspace  string   `json:"workspace,omitempty"`
	Title      string   `json:"title"`
	Question   string   `json:"question"`
	LegalBasis string   `json:"legal_basis"`
	Scope      []string `json:"scope"`
}
type planProposedData struct {
	Steps []PlanStep `json:"steps"`
	Scope []string   `json:"scope"`
}
type planApprovedData struct {
	Digest string `json:"digest"`
	Note   string `json:"note,omitempty"`
}
type nextChecksData struct {
	Checks []PlanStep `json:"checks"`
}
type phaseAdvancedData struct {
	To   Phase  `json:"to"`
	Note string `json:"note,omitempty"`
}
type objectionRuledData struct {
	ID        string `json:"id"`
	Ruling    string `json:"ruling"`
	Rationale string `json:"rationale"`
}
type reviewData struct {
	Stage        string `json:"stage"`
	ClaimsDigest string `json:"claims_digest"`
}
type reportSignedData struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Name   string `json:"name"`
}
type sealedData struct {
	ManifestSHA256 string `json:"manifest_sha256"`
	HeadSeq        uint64 `json:"head_seq"`
	HeadHash       string `json:"head_hash"`
}
type addendumData struct {
	Text     string `json:"text"`
	SealHash string `json:"seal_hash"`
}

// Replay derives the case state from events. It does not verify the chain;
// call Log.VerifyChain separately (Store.Load does both).
func Replay(events []Event) (*State, error) {
	if len(events) == 0 {
		return nil, errors.New("case has no events")
	}
	st := &State{Phase: PhaseScope, Round: 1}
	var seenOpen bool
	for _, ev := range events {
		st.Entries = int(ev.Seq)
		st.Head = ev.Hash
		switch ev.Type {
		case EvCaseOpened:
			if seenOpen {
				continue
			}
			var d caseOpenedData
			if err := json.Unmarshal(ev.Data, &d); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			seenOpen = true
			st.ID, st.Title, st.Question, st.LegalBasis = d.ID, d.Title, d.Question, d.LegalBasis
			st.Scope, st.OpenedBy, st.Workspace = d.Scope, ev.Actor, d.Workspace
		case EvPlanProposed:
			if st.Phase != PhaseScope {
				continue
			}
			var d planProposedData
			if err := json.Unmarshal(ev.Data, &d); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			st.Plan, st.Scope = d.Steps, d.Scope
			st.PlanApproved, st.ApprovedBy = false, ""
			st.PlanDigest = PlanDigestOf(st.LegalBasis, st.Scope, st.Plan)
		case EvPlanApproved:
			var d planApprovedData
			if err := json.Unmarshal(ev.Data, &d); err != nil || !IsUser(ev.Actor) {
				continue
			}
			if st.Phase == PhaseScope && len(st.Plan) > 0 && d.Digest == st.PlanDigest {
				st.PlanApproved, st.ApprovedBy = true, ev.Actor
				st.Phase = PhaseCollect
			}
		case EvEvidenceCaptured:
			var r EvidenceRecord
			if err := json.Unmarshal(ev.Data, &r); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			r.Collector, r.Seq = ev.Actor, ev.Seq
			if r.CapturedAt == "" {
				r.CapturedAt = ev.Time
			}
			st.Evidence = append(st.Evidence, r)
		case EvClaimAdded:
			var c Claim
			if err := json.Unmarshal(ev.Data, &c); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			c.Actor, c.Time, c.Seq = ev.Actor, ev.Time, ev.Seq
			if c.Supersedes != "" {
				for i := range st.Claims {
					if st.Claims[i].ID == c.Supersedes {
						st.Claims[i].Superseded = true
					}
				}
			}
			st.Claims = append(st.Claims, c)
		case EvNextChecks:
			var d nextChecksData
			if err := json.Unmarshal(ev.Data, &d); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			st.NextChecks = d.Checks
		case EvPhaseAdvanced:
			var d phaseAdvancedData
			if err := json.Unmarshal(ev.Data, &d); err != nil || !IsUser(ev.Actor) {
				continue
			}
			if validTransition(st.Phase, d.To) {
				if st.Phase == PhaseChallenge && d.To == PhaseCollect {
					st.Round++
					st.ApprovedChecks = append(st.ApprovedChecks, st.NextChecks...)
					st.NextChecks = nil
				}
				if st.Phase == PhaseCollect && d.To == PhaseScope {
					st.Plan = nil
					st.PlanDigest = ""
					st.PlanApproved = false
					st.ApprovedBy = ""
				}
				st.Phase = d.To
			}
		case EvObjectionRaised:
			var o Objection
			if err := json.Unmarshal(ev.Data, &o); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			o.Actor, o.Time, o.Seq = ev.Actor, ev.Time, ev.Seq
			st.Objections = append(st.Objections, o)
		case EvObjectionRuled:
			var d objectionRuledData
			if err := json.Unmarshal(ev.Data, &d); err != nil || !IsUser(ev.Actor) {
				continue
			}
			for i := range st.Objections {
				o := &st.Objections[i]
				if o.ID == d.ID && o.Open() {
					o.Ruling, o.Rationale, o.RuledBy = d.Ruling, d.Rationale, ev.Actor
					if d.Ruling == "sustained" && o.ClaimID != "" {
						for j := range st.Claims {
							if st.Claims[j].ID == o.ClaimID {
								st.Claims[j].Disputed = true
							}
						}
					}
				}
			}
		case EvReviewCompleted:
			var d reviewData
			if err := json.Unmarshal(ev.Data, &d); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			st.Reviews = append(st.Reviews, Review{Stage: d.Stage, ClaimsDigest: d.ClaimsDigest, Actor: ev.Actor, Seq: ev.Seq})
		case EvReportGenerated:
			var r ReportRecord
			if err := json.Unmarshal(ev.Data, &r); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			r.Time, r.Seq = ev.Time, ev.Seq
			st.Reports = append(st.Reports, r)
		case EvReportSigned:
			var d reportSignedData
			if err := json.Unmarshal(ev.Data, &d); err != nil || !IsUser(ev.Actor) {
				continue
			}
			if st.Phase == PhaseReport {
				st.SignedBy = ev.Actor
				st.Phase = PhaseSigned
			}
		case EvSealed:
			var d sealedData
			if err := json.Unmarshal(ev.Data, &d); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			if st.Phase == PhaseSigned && !st.Sealed {
				st.Sealed, st.SealHash = true, d.ManifestSHA256
			}
		case EvAddendum:
			var d addendumData
			if err := json.Unmarshal(ev.Data, &d); err != nil {
				return nil, fmt.Errorf("event %d: %w", ev.Seq, err)
			}
			if st.Sealed {
				st.Addenda = append(st.Addenda, Addendum{Text: d.Text, Actor: ev.Actor, Time: ev.Time, SealHash: d.SealHash})
			}
		}
	}
	if !seenOpen {
		return nil, errors.New("case log does not begin with case_opened")
	}
	return st, nil
}

func validTransition(from, to Phase) bool {
	switch from {
	case PhaseCollect:
		return to == PhaseChallenge || to == PhaseScope
	case PhaseChallenge:
		return to == PhaseCollect || to == PhaseReport
	case PhaseReport:
		// the cross-examination or the user found a problem: back to challenge
		return to == PhaseChallenge
	}
	return false
}

// Store is a case directory on disk.
type Store struct {
	Dir string
	Log *Log
}

// Root is the directory that holds all cases for a workspace.
func Root(workspace string) string { return filepath.Join(workspace, ".unjess-osint") }

// ErrNoActiveCase is returned when a workspace has no active case.
var ErrNoActiveCase = errors.New("no active OSINT case; open one with osint_case_open")

func newID() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return "CASE-" + time.Now().UTC().Format("20060102-1504") + "-" + hex.EncodeToString(b[:])
}

// ValidID reports whether id is a well-formed case identifier (also guards
// against path traversal).
func ValidID(id string) bool {
	if !strings.HasPrefix(id, "CASE-") || len(id) > 40 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r == '-') {
			return false
		}
	}
	return true
}

// OpenStore returns the store for an existing case.
func OpenStore(workspace, id string) (*Store, error) {
	if !ValidID(id) {
		return nil, fmt.Errorf("invalid case id %q", id)
	}
	dir := filepath.Join(Root(workspace), id)
	if _, err := os.Stat(filepath.Join(dir, "custody.jsonl")); err != nil {
		return nil, fmt.Errorf("case %s not found", id)
	}
	return &Store{Dir: dir, Log: OpenLog(filepath.Join(dir, "custody.jsonl"))}, nil
}

// ActiveID returns the workspace's active case id, or "".
func ActiveID(workspace string) string {
	b, err := os.ReadFile(filepath.Join(Root(workspace), "ACTIVE"))
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(b))
	if !ValidID(id) {
		return ""
	}
	return id
}

// SetActive marks a case as the workspace's active case.
func SetActive(workspace, id string) error {
	if !ValidID(id) {
		return fmt.Errorf("invalid case id %q", id)
	}
	if err := os.MkdirAll(Root(workspace), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(Root(workspace), "ACTIVE"), []byte(id), 0o644)
}

// ClearActive clears the active case pointer.
func ClearActive(workspace string) error {
	err := os.Remove(filepath.Join(Root(workspace), "ACTIVE"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// OpenActive returns the active case's store.
func OpenActive(workspace string) (*Store, error) {
	id := ActiveID(workspace)
	if id == "" {
		return nil, ErrNoActiveCase
	}
	return OpenStore(workspace, id)
}

// ListCases returns the ids of all cases in a workspace, newest first.
func ListCases(workspace string) []string {
	entries, err := os.ReadDir(Root(workspace))
	if err != nil {
		return nil
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && ValidID(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	return ids
}

// NormalizeScope lower-cases, trims and de-duplicates scope entries.
func NormalizeScope(scope []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range scope {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// OpenCase creates a case and its genesis event. Intake requires a question,
// a stated legal basis and an explicit scope.
func OpenCase(workspace, title, question, legalBasis string, scope []string, actor string) (*Store, error) {
	return OpenCaseIn(workspace, "", title, question, legalBasis, scope, actor)
}

// OpenCaseIn opens a case inside a target workspace (wsID may be empty).
func OpenCaseIn(workspace, wsID, title, question, legalBasis string, scope []string, actor string) (*Store, error) {
	title, question, legalBasis = strings.TrimSpace(title), strings.TrimSpace(question), strings.TrimSpace(legalBasis)
	scope = NormalizeScope(scope)
	switch {
	case question == "":
		return nil, &Blocked{"intake_question", "an investigation question is required"}
	case len(legalBasis) < 15:
		return nil, &Blocked{"intake_legal_basis", "state the legal basis or authorisation for this investigation (at least a sentence)"}
	case len(scope) == 0:
		return nil, &Blocked{"intake_scope", "list the domains, hosts or identifiers that are in scope (use \"*\" only if the user explicitly approves open scope)"}
	}
	if title == "" {
		title = question
		if len(title) > 80 {
			title = title[:80]
		}
	}
	id := newID()
	dir := filepath.Join(Root(workspace), id)
	if err := os.MkdirAll(filepath.Join(dir, "evidence"), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o755); err != nil {
		return nil, err
	}
	s := &Store{Dir: dir, Log: OpenLog(filepath.Join(dir, "custody.jsonl"))}
	if _, err := s.Log.Append(EvCaseOpened, actor, caseOpenedData{ID: id, Workspace: wsID, Title: title, Question: question, LegalBasis: legalBasis, Scope: scope}); err != nil {
		return nil, err
	}
	if err := SetActive(workspace, id); err != nil {
		return nil, err
	}
	return s, nil
}
