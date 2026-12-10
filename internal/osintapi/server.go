// Package osintapi is the HTTP server of the Unjess OSINT harness: the case
// API, the human decision gates, the investigation chat and the UI.
package osintapi

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Bexx1107/Unjess-OSINT/internal/config"
	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
	"github.com/Bexx1107/Unjess-OSINT/internal/osintagent"
)

//go:embed ui.html
var uiHTML []byte

// Server serves the OSINT harness.
type Server struct {
	Host   string
	Port   int
	Home   string
	Engine *osintagent.Engine
	srv    *http.Server
}

// New creates a server. Cases live under <home>/.unjess-osint.
func New(host string, port int, home string) *Server {
	return &Server{Host: host, Port: port, Home: home, Engine: osintagent.NewEngine(home)}
}

// Handler builds the routes.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", s.ui)
	m.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "app": "unjess-osint"})
	})
	m.HandleFunc("GET /api/cases", s.cases)
	m.HandleFunc("GET /api/case", s.caseState)
	m.HandleFunc("POST /api/case/open", s.openCase)
	m.HandleFunc("GET /api/custody", s.custody)
	m.HandleFunc("GET /api/evidence", s.evidence)
	m.HandleFunc("GET /api/report", s.report)
	m.HandleFunc("POST /api/verify", s.verify)
	m.HandleFunc("POST /api/gate/approve-plan", s.approvePlan)
	m.HandleFunc("POST /api/gate/advance", s.advance)
	m.HandleFunc("POST /api/gate/rule", s.rule)
	m.HandleFunc("POST /api/gate/sign", s.sign)
	m.HandleFunc("GET /api/live", s.live)
	m.HandleFunc("POST /api/message", s.message)
	m.HandleFunc("POST /api/answer", s.answer)
	m.HandleFunc("POST /api/abort", s.abort)
	m.HandleFunc("GET /api/skills", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"skills": osintagent.Skills()})
	})
	m.HandleFunc("GET /api/models", s.models)
	m.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		st := s.Engine.GetSettings()
		eff, localAuto := s.Engine.EffectiveConcurrency()
		writeJSON(w, 200, map[string]any{
			"model":              st.Model,
			"provider":           st.Provider,
			"agent_model":        st.AgentModel,
			"agent_provider":     st.AgentProvider,
			"max_parallel":       st.MaxParallel,
			"reasoning_effort":   st.Effort,
			"effective_parallel": eff,
			"is_local_auto":      localAuto,
		})
	})
	m.HandleFunc("POST /api/settings", s.saveSettings)
	s.registerWorkspaceRoutes(m)
	return localOnly(s.Host, m)
}

// Start runs the server until Shutdown.
func (s *Server) Start() error {
	s.srv = &http.Server{
		Addr:              net.JoinHostPort(s.Host, strconv.Itoa(s.Port)),
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s.srv.ListenAndServe()
}

// Shutdown stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}

// localOnly rejects cross-origin browser requests so a web page the
// investigator visits cannot drive the harness or pass a gate.
func localOnly(host string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && !isLocal(o) {
			http.Error(w, "Forbidden: cross-origin request rejected", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("Origin") == "" {
			if ref := r.Header.Get("Referer"); ref != "" && !isLocal(ref) {
				http.Error(w, "Forbidden: cross-origin request rejected", http.StatusForbidden)
				return
			}
		}
		h, _, _ := net.SplitHostPort(r.Host)
		if h == "" {
			h = r.Host
		}
		if (host == "127.0.0.1" || host == "localhost") && h != "127.0.0.1" && h != "localhost" {
			http.Error(w, "Forbidden: unexpected Host header", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func isLocal(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "localhost"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func osintErr(w http.ResponseWriter, err error) {
	if b, ok := osint.IsBlocked(err); ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": b.Detail, "rule": b.Rule, "blocked": true})
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

// operator cleans the investigator's name. It is recorded in the custody log
// as a label; it is not authentication.
func operator(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.TrimSpace(name))
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		if u, err := user.Current(); err == nil && u.Username != "" {
			name = u.Username
		} else {
			name = "investigator"
		}
	}
	return name
}

func (s *Server) ui(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if p := os.Getenv("UNJESS_OSINT_UI"); p != "" { // live UI development
		if b, err := os.ReadFile(p); err == nil {
			_, _ = w.Write(b)
			return
		}
	}
	_, _ = w.Write(uiHTML)
}

func (s *Server) store(w http.ResponseWriter, id string) (*osint.Store, bool) {
	st, err := osint.OpenStore(s.Home, strings.TrimSpace(id))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return nil, false
	}
	return st, true
}

type caseItem struct {
	ID        string `json:"id"`
	Workspace string `json:"workspace,omitempty"`
	Title     string `json:"title"`
	Phase     string `json:"phase"`
	Running   bool   `json:"running"`
	Error     string `json:"error,omitempty"`
}

func (s *Server) cases(w http.ResponseWriter, r *http.Request) {
	wsFilter := strings.TrimSpace(r.URL.Query().Get("ws"))
	ids := osint.ListCases(s.Home)
	if wsFilter != "" && osint.ValidWSID(wsFilter) {
		ids = osint.CasesIn(s.Home, wsFilter)
	}
	out := []caseItem{}
	for _, id := range ids {
		it := caseItem{ID: id}
		if st, err := osint.OpenStore(s.Home, id); err == nil {
			if state, err := st.Load(); err == nil {
				it.Title, it.Phase, it.Workspace = state.Title, string(state.Phase), state.Workspace
			} else {
				it.Error = err.Error()
			}
		}
		if lv := s.Engine.Live(id); lv["running"] == true {
			it.Running = true
		}
		out = append(out, it)
	}
	writeJSON(w, 200, map[string]any{"cases": out, "data_dir": osint.Root(s.Home)})
}

func (s *Server) caseState(w http.ResponseWriter, r *http.Request) {
	st, ok := s.store(w, r.URL.Query().Get("id"))
	if !ok {
		return
	}
	chain := st.Log.VerifyChain(0, "")
	res := map[string]any{"chain": chain, "case": nil, "dir": st.Dir}
	if state, err := st.Load(); err == nil {
		res["case"] = osint.Summary(state)
	} else {
		res["error"] = err.Error()
	}
	writeJSON(w, 200, res)
}

func (s *Server) openCase(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Workspace  string   `json:"workspace"`
		Title      string   `json:"title"`
		Question   string   `json:"question"`
		LegalBasis string   `json:"legal_basis"`
		Scope      []string `json:"scope"`
		Name       string   `json:"name"`
	}
	if !decode(w, r, &b) {
		return
	}
	wsID := strings.TrimSpace(b.Workspace)
	if wsID != "" && !osint.ValidWSID(wsID) {
		writeErr(w, 400, "invalid workspace id")
		return
	}
	actor := osint.ActorUser + operator(b.Name)
	// Auto-create a dedicated Target Workspace if the investigator opened a case
	// without selecting an existing workspace, so Entity Correlation & Intel views
	// always have an isolated workspace for the target.
	if wsID == "" {
		wsName := strings.TrimSpace(b.Title)
		if wsName == "" {
			wsName = strings.TrimSpace(b.Question)
			if len(wsName) > 60 {
				wsName = wsName[:60]
			}
		}
		var ids []osint.Identifier
		for _, sc := range osint.NormalizeScope(b.Scope) {
			if sc == "*" || sc == "all" || sc == "any" {
				continue
			}
			ids = append(ids, osint.Identifier{Type: "auto", Value: sc})
		}
		if wsName != "" {
			if ws, err := osint.CreateWorkspace(s.Home, osint.Workspace{
				Name:        wsName,
				Kind:        "other",
				Description: strings.TrimSpace(b.Question),
				Identifiers: ids,
			}, actor); err == nil {
				wsID = ws.ID
			}
		}
	}
	st, err := osint.OpenCaseIn(s.Home, wsID, b.Title, b.Question, b.LegalBasis, b.Scope, actor)
	if err != nil {
		osintErr(w, err)
		return
	}
	state, err := st.Load()
	if err != nil {
		osintErr(w, err)
		return
	}
	// Kick off the lead investigator: it proposes the plan and stops at the gate.
	out := osint.Summary(state)
	if err := s.Engine.Send(state.ID, "A new case has been opened. Review the question, legal basis and scope. If anything essential is unclear, ask me. Otherwise propose the investigation plan and stop at the approval gate.", operator(b.Name)); err != nil {
		out["follow_up_error"] = err.Error()
	}
	writeJSON(w, 200, out)
}

func (s *Server) custody(w http.ResponseWriter, r *http.Request) {
	st, ok := s.store(w, r.URL.Query().Get("id"))
	if !ok {
		return
	}
	events, err := st.Log.Read()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	start := 0
	if len(events) > limit {
		start = len(events) - limit
	}
	writeJSON(w, 200, map[string]any{"events": events[start:], "total": len(events), "chain": st.Log.VerifyChain(0, "")})
}

// evidence serves a stored artifact as a download after re-checking its hash.
// Evidence is untrusted content and is never rendered by the harness.
func (s *Server) evidence(w http.ResponseWriter, r *http.Request) {
	st, ok := s.store(w, r.URL.Query().Get("id"))
	if !ok {
		return
	}
	sha := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha")))
	data, err := st.ReadEvidence(sha)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.bin"`, sha))
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Content-SHA256", sha)
	_, _ = w.Write(data)
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	st, ok := s.store(w, r.URL.Query().Get("id"))
	if !ok {
		return
	}
	file := filepath.Base(strings.TrimSpace(r.URL.Query().Get("file")))
	if !strings.HasSuffix(file, ".pdf") || strings.HasPrefix(file, ".") {
		writeErr(w, 400, "invalid report file")
		return
	}
	data, err := os.ReadFile(filepath.Join(st.Dir, "reports", file))
	if err != nil {
		writeErr(w, 404, "report not found")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, file))
	w.Header().Set("X-Content-SHA256", osint.HashBytes(data))
	_, _ = w.Write(data)
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID, Name string }
	if !decode(w, r, &b) {
		return
	}
	st, ok := s.store(w, b.ID)
	if !ok {
		return
	}
	rep, err := st.Verify(osint.ActorUser+operator(b.Name), true)
	if err != nil {
		osintErr(w, err)
		return
	}
	writeJSON(w, 200, rep)
}

type gateBody struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Digest    string `json:"digest"`
	Note      string `json:"note"`
	To        string `json:"to"`
	Objection string `json:"objection"`
	Ruling    string `json:"ruling"`
	Rationale string `json:"rationale"`
}

// gate runs a human decision and, when it unlocks agent work, tells the lead
// investigator to continue.
func (s *Server) gate(w http.ResponseWriter, r *http.Request, do func(st *osint.Store, b gateBody, actor string) (*osint.State, error), followUp func(b gateBody, state *osint.State) string) {
	var b gateBody
	if !decode(w, r, &b) {
		return
	}
	st, ok := s.store(w, b.ID)
	if !ok {
		return
	}
	state, err := do(st, b, osint.ActorUser+operator(b.Name))
	if err != nil {
		osintErr(w, err)
		return
	}
	out := osint.Summary(state)
	if followUp != nil {
		if msg := followUp(b, state); msg != "" {
			if err := s.Engine.Send(state.ID, msg, operator(b.Name)); err != nil {
				out["follow_up_error"] = err.Error()
			}
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) approvePlan(w http.ResponseWriter, r *http.Request) {
	s.gate(w, r, func(st *osint.Store, b gateBody, actor string) (*osint.State, error) {
		return st.ApprovePlan(actor, b.Digest, b.Note)
	}, func(b gateBody, _ *osint.State) string {
		m := "I approved the plan. Start collection: run the collectors for the approved checks, then the verifier and the orchestrator, and report back."
		if strings.TrimSpace(b.Note) != "" {
			m += " My note: " + b.Note
		}
		return m
	})
}

func (s *Server) advance(w http.ResponseWriter, r *http.Request) {
	s.gate(w, r, func(st *osint.Store, b gateBody, actor string) (*osint.State, error) {
		return st.Advance(actor, osint.Phase(b.To), b.Note)
	}, func(b gateBody, state *osint.State) string {
		note := ""
		if strings.TrimSpace(b.Note) != "" {
			note = " My note: " + b.Note
		}
		switch state.Phase {
		case osint.PhaseScope:
			return "I reopened the scope phase so we can amend the plan. Propose the updated investigation plan with osint_plan_propose and stop at the approval gate." + note
		case osint.PhaseChallenge:
			return "I closed collection. Run opposing counsel on the current findings and report the objections." + note
		case osint.PhaseCollect:
			return "Start the next collection round with the next checks I want run." + note
		case osint.PhaseReport:
			return "Move to the report: run the report writer, then the cross-examiner on the draft, and report back." + note
		}
		return ""
	})
}

func (s *Server) rule(w http.ResponseWriter, r *http.Request) {
	s.gate(w, r, func(st *osint.Store, b gateBody, actor string) (*osint.State, error) {
		return st.RuleObjection(actor, b.Objection, b.Ruling, b.Rationale)
	}, nil)
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	s.gate(w, r, func(st *osint.Store, b gateBody, actor string) (*osint.State, error) {
		return st.SignReport(actor, operator(b.Name))
	}, nil)
}

func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if !osint.ValidID(id) {
		writeErr(w, 400, "invalid case id")
		return
	}
	writeJSON(w, 200, map[string]any{"live": s.Engine.Live(id), "transcript": s.Engine.Transcript(id)})
}

func (s *Server) message(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID, Text, Name string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.Engine.Send(b.ID, b.Text, operator(b.Name)); err != nil {
		osintErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID, Answer string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.Engine.Answer(b.ID, b.Answer); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) abort(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID string }
	if !decode(w, r, &b) {
		return
	}
	writeJSON(w, 200, map[string]any{"stopped": s.Engine.Abort(b.ID)})
}

func (s *Server) models(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, config.DiscoverModels(config.LoadConfig(), "", ""))
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	var b osintagent.Settings
	if !decode(w, r, &b) {
		return
	}
	if err := s.Engine.SaveSettings(b); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, b)
}
