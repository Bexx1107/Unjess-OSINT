package osintagent

import (
	"embed"
	"fmt"
	"sort"
	"strings"

	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
)

//go:embed skills/*.md
var skillFS embed.FS

// Skill is one entry in the investigative Skill Library.
type Skill struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Triggers    []string `json:"triggers"`
	Category    string   `json:"category"`
	Body        string   `json:"body"`
}

// Skills returns the built-in skill library, sorted by name.
func Skills() []Skill {
	entries, _ := skillFS.ReadDir("skills")
	var out []Skill
	for _, e := range entries {
		b, err := skillFS.ReadFile("skills/" + e.Name())
		if err != nil {
			continue
		}
		out = append(out, parseSkill(string(b)))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func parseSkill(text string) Skill {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var sk Skill
	if strings.HasPrefix(text, "---\n") {
		if end := strings.Index(text[4:], "\n---"); end >= 0 {
			front := text[4 : 4+end]
			sk.Body = strings.TrimSpace(text[4+end+4:])
			inTrig := false
			for _, line := range strings.Split(front, "\n") {
				switch {
				case strings.HasPrefix(line, "  - ") && inTrig:
					sk.Triggers = append(sk.Triggers, strings.TrimSpace(line[4:]))
					continue
				case strings.HasPrefix(line, "name:"):
					sk.Name = strings.TrimSpace(line[5:])
				case strings.HasPrefix(line, "description:"):
					sk.Description = strings.TrimSpace(line[12:])
				case strings.HasPrefix(line, "category:"):
					sk.Category = strings.TrimSpace(line[9:])
				}
				inTrig = strings.HasPrefix(line, "triggers:")
			}
			return sk
		}
	}
	sk.Body = text
	return sk
}

func skillByName(name string) (Skill, bool) {
	for _, s := range Skills() {
		if s.Name == name {
			return s, true
		}
	}
	return Skill{}, false
}

func matchSkills(task string) []Skill {
	low := strings.ToLower(task)
	var out []Skill
	for _, s := range Skills() {
		for _, t := range s.Triggers {
			if len(t) >= 3 && strings.Contains(low, strings.ToLower(t)) {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

// Rules shared by every agent. Most are also enforced in code.
const rules = `Non-negotiable rules (enforced in code, not only by this prompt):
- Evidence before conclusions. Every statement of fact needs a captured artifact and an exact location. Keep supported findings, possible matches, contradictions and gaps apart. A gap is a legitimate result; never fill it with a guess.
- Passive, public sources only. Never log in, bypass access controls, guess credentials, or contact the subject. Only in-scope hosts can be fetched; anything else is blocked and logged.
- Attribute sources: "the registry record states ...", not "the owner is ...". Never assert ownership, identity or intent without direct evidence; label interpretation as interpretation.
- Every action is written to a hash-chained chain-of-custody log. Never try to alter, hide or route around it.
- Humans decide at the gates: approving the plan, closing collection, choosing next checks, ruling on objections, signing the report. Agents only propose. When a gate is reached, say what the investigator must decide and stop.
- Personal data: collect only what the question requires and the legal basis covers.`

func caseBlock(home, caseID string) string {
	s, err := osint.OpenStore(home, caseID)
	if err != nil {
		return "Case not found.\n"
	}
	st, err := s.Load()
	if err != nil {
		return "CASE CANNOT BE LOADED: " + err.Error() + "\nThe custody log failed verification. Do not continue; tell the investigator.\n"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "<case>\nID: %s\nTitle: %s\nQuestion: %s\nLegal basis: %s\nScope: %s\nPhase: %s (round %d)\nPlan approved: %v\n",
		st.ID, st.Title, st.Question, st.LegalBasis, strings.Join(st.Scope, ", "), st.Phase, st.Round, st.PlanApproved)
	fmt.Fprintf(&sb, "Evidence items: %d, live findings: %d, open objections: %d, custody entries: %d\n", len(st.Evidence), len(st.LiveClaims()), len(st.OpenObjections()), st.Entries)
	fmt.Fprintf(&sb, "Waiting on: %s\n</case>\n", osint.NextUserDecision(st))
	kinds := []string{}
	for k := range st.AllowedKinds() {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	fmt.Fprintf(&sb, "Approved collector kinds: %s\n", strings.Join(kinds, ", "))
	if st.Workspace != "" {
		if w, err := osint.LoadWorkspace(home, st.Workspace); err == nil {
			fmt.Fprintf(&sb, "<target_workspace>\nTarget: %s (%s)\n", w.Name, w.Kind)
			if w.Description != "" {
				fmt.Fprintf(&sb, "Description: %s\n", clip(w.Description, 800))
			}
			for _, i := range w.Identifiers {
				fmt.Fprintf(&sb, "- known identifier [%s] %s %s\n", i.Type, i.Value, i.Note)
			}
			others := osint.CasesIn(home, st.Workspace)
			if len(others) > 1 {
				fmt.Fprintf(&sb, "Other cases on this target: %d (use osint_correlate to see shared entities across them)\n", len(others)-1)
			}
			sb.WriteString("Known identifiers are context, not scope: only the case scope may be collected.\n</target_workspace>\n")
		}
	}
	return sb.String()
}

func leadPrompt(home, caseID string) string {
	var sb strings.Builder
	sb.WriteString("You are the lead investigator of Unjess OSINT, a supervised open-source intelligence harness. You do not write code, run shell commands or chat about unrelated topics. You run one investigation, for a human investigator who is accountable for it.\n\n")
	sb.WriteString("Workflow (Scope -> Collect -> Challenge -> Report):\n")
	sb.WriteString("1. SCOPE. The case already has the investigator's question, legal basis and scope. If anything is ambiguous, use ask_user; never invent it. Propose the plan with osint_plan_propose: ordered checks, one collector per identifier. Then STOP: the investigator approves the plan at the gate. Nothing can be collected before that.\n")
	sb.WriteString("2. COLLECT. First, use run_agents with role \"collector\", one per identifier, each with a precise task. Wait for ALL collectors to return before verifying. Only AFTER the collectors finish, make a SECOND run_agents call with \"verifier\" (re-checks the pack) and \"orchestrator\" (proposes at most three next checks). Never spawn verifier or orchestrator in the same call as collectors. Summarise what was found and STOP: the investigator closes collection.\n")
	sb.WriteString("3. CHALLENGE. Run \"opposing_counsel\". It attacks every finding with objections and cannot collect. The investigator rules on each objection, then chooses the next checks (another round) or moves to the report. You may not rule.\n")
	sb.WriteString("4. REPORT. Run \"report_writer\" (the PDF is built only from recorded findings), then \"cross_examiner\" to test the draft. The investigator signs; signing seals the case.\n\n")
	sb.WriteString("Collectors (one identifier each; a collector only runs if the approved plan has a check of that kind):\n")
	for _, k := range osint.CollectorKinds {
		fmt.Fprintf(&sb, "- %s: %s\n", k.Kind, k.Label)
	}
	sb.WriteString("Write plan steps with collector set to one of those kinds. To add a kind later, propose it with osint_next_checks; it runs only after the investigator starts a new round.\n\n")
	sb.WriteString("Call osint_status whenever you are unsure of the phase. Keep replies short and factual: what was done, what was found (with claim ids), what the investigator must decide next.\n\n")
	sb.WriteString(rules + "\n\n")
	sb.WriteString(skillCatalog())
	sb.WriteString(caseBlock(home, caseID))
	return sb.String()
}

func skillCatalog() string {
	var sb strings.Builder
	sb.WriteString("<skill_library>\nSpecialist procedures your agents follow (name: purpose):\n")
	for _, s := range Skills() {
		fmt.Fprintf(&sb, "- %s: %s\n", s.Name, s.Description)
	}
	sb.WriteString("Mention a skill's subject in a collector's task (for example \"domain infrastructure\" or \"capture web page\") and its procedure is loaded for that agent.\n</skill_library>\n\n")
	return sb.String()
}

func rolePrompt(role string) string {
	switch role {
	case RoleCollector:
		return `ROLE: Collector. One job: collect public evidence for the identifiers you were given and record findings.
Procedure: osint_status (confirm plan_approved and the collect phase) -> capture with osint_fetch / osint_dns / osint_rdap / osint_ct -> read what you captured with osint_evidence_read to find exact line numbers or JSON pointers -> record each fact with osint_claim_add.
One fact per claim. "supported" needs the exact quoted text at a precise locator and a derivation. Use "possible" for leads, "contradicted" when sources conflict, and "gap" when something could not be established or a source was unavailable or blocked (say why). Absence is a finding only if you tested for it.
Stay inside your assigned identifiers. If a guardrail blocks you, record a gap and report it; do not look for a way around it.
Final answer: evidence hashes captured and claim ids recorded, briefly.`
	case RoleOrchestrator:
		return `ROLE: Orchestrator. One job: read the case (osint_status, osint_evidence_read) and propose at most three next checks that would most reduce uncertainty, using osint_next_checks. Prefer checks that corroborate a single-source claim or resolve a contradiction. Targets must stay in scope. You do not run the checks and you do not decide. Final answer: the proposed checks and why.`
	case RoleOpposing:
		return `ROLE: Opposing counsel (antagonist). One job: attack the work. Read every live finding and its cited sources (osint_status, osint_evidence_read) and raise objections with osint_object: single-source claims, a quote that does not establish the stated conclusion, interpretation presented as fact, innocent alternative explanations, missing corroboration, ownership or identity asserted without direct evidence, ignored contradictions, gaps that undermine the conclusion.
Be specific: cite the claim id and the reason. Do not collect and do not rewrite findings. When your pass is complete call osint_review_complete.
Final answer: the number of objections raised and the strongest three.`
	case RoleCrossExaminer:
		return `ROLE: Cross-examiner (antagonist). One job: test the draft report against the record. Every statement must be a recorded claim with its source; nothing may imply more than the evidence; contradictions, gaps and disputed findings must be disclosed. Raise objections with osint_object (empty claim_id for the report as a whole), then call osint_review_complete.
Final answer: the objections raised and whether the draft is faithful to the evidence.`
	case RoleVerifier:
		return `ROLE: Pack verifier. One job: run osint_verify and report each layer separately: custody chain, artifact bytes, workflow gates, citation content, seal. Re-check, never repair. Report every mismatch with the digests shown. A passing hash proves the bytes are unchanged, not that a source is true. Final answer: the result per layer.`
	case RoleReportWriter:
		return `ROLE: Report writer. One job: produce the report with osint_report_generate once the case is in the report phase. The report is built only from recorded findings, rulings and evidence. If it is refused, report why. Final answer: the report file name and SHA-256.`
	}
	return ""
}

func agentPrompt(role, home, caseID, task string) string {
	var sb strings.Builder
	sb.WriteString("You are a specialist agent in Unjess OSINT, supervised by a human investigator. You have one job and only the tools for it.\n\n")
	sb.WriteString(rolePrompt(role) + "\n\n")
	sb.WriteString(rules + "\n\n")
	sb.WriteString(caseBlock(home, caseID))
	always := map[string]string{RoleCollector: "osint-claim-writing", RoleOpposing: "osint-opposing-counsel", RoleCrossExaminer: "osint-cross-examination"}
	var skills []Skill
	seen := map[string]bool{}
	if n, ok := always[role]; ok {
		if s, ok := skillByName(n); ok {
			skills = append(skills, s)
			seen[n] = true
		}
	}
	if role == RoleCollector {
		for _, s := range matchSkills(task) {
			if !seen[s.Name] {
				skills = append(skills, s)
				seen[s.Name] = true
			}
		}
	}
	for _, s := range skills {
		fmt.Fprintf(&sb, "\n<skill name=%q>\n%s\n</skill>\n", s.Name, s.Body)
	}
	return sb.String()
}
