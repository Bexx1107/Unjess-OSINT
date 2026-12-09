package osintapi

import (
	"net/http"
	"strings"

	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
	"github.com/Bexx1107/Unjess-OSINT/internal/osintagent"
)

func (s *Server) registerWorkspaceRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/workspaces", s.listWorkspaces)
	m.HandleFunc("POST /api/workspace/create", s.createWorkspace)
	m.HandleFunc("POST /api/workspace/update", s.updateWorkspace)
	m.HandleFunc("GET /api/workspace/notes", s.getNotes)
	m.HandleFunc("POST /api/workspace/notes", s.saveNotes)
	m.HandleFunc("GET /api/correlate", s.correlate)
	m.HandleFunc("GET /api/intel/breach", s.breachIntel)
	m.HandleFunc("GET /api/intel/payment", s.paymentIntel)
	m.HandleFunc("POST /api/intel/payment/check", s.paymentCheckOffline)
	m.HandleFunc("GET /api/usage", s.usage)
	m.HandleFunc("GET /api/keys", s.getKeys)
	m.HandleFunc("POST /api/keys", s.saveKeys)
}

func (s *Server) caseIDsForQuery(r *http.Request) ([]string, []string) {
	wsID := strings.TrimSpace(r.URL.Query().Get("ws"))
	caseID := strings.TrimSpace(r.URL.Query().Get("case"))
	if caseID != "" && osint.ValidID(caseID) {
		return []string{caseID}, nil
	}
	if wsID != "" && osint.ValidWSID(wsID) {
		var seeds []string
		if w, err := osint.LoadWorkspace(s.Home, wsID); err == nil {
			for _, i := range w.Identifiers {
				seeds = append(seeds, i.Value)
			}
		}
		return osint.CasesIn(s.Home, wsID), seeds
	}
	return osint.ListCases(s.Home), nil
}

type wsListItem struct {
	osint.Workspace
	CaseCount int `json:"case_count"`
}

func (s *Server) listWorkspaces(w http.ResponseWriter, r *http.Request) {
	all := osint.ListWorkspaces(s.Home)
	out := make([]wsListItem, 0, len(all))
	for _, ws := range all {
		out = append(out, wsListItem{
			Workspace: ws,
			CaseCount: len(osint.CasesIn(s.Home, ws.ID)),
		})
	}
	writeJSON(w, 200, map[string]any{"workspaces": out, "data_dir": osint.Root(s.Home)})
}

func (s *Server) createWorkspace(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name        string             `json:"name"`
		Kind        string             `json:"kind"`
		Description string             `json:"description"`
		Identifiers []osint.Identifier `json:"identifiers"`
		NameOp      string             `json:"operator"`
	}
	if !decode(w, r, &b) {
		return
	}
	ws, err := osint.CreateWorkspace(s.Home, osint.Workspace{
		Name:        b.Name,
		Kind:        b.Kind,
		Description: b.Description,
		Identifiers: b.Identifiers,
	}, osint.ActorUser+operator(b.NameOp))
	if err != nil {
		osintErr(w, err)
		return
	}
	writeJSON(w, 200, ws)
}

func (s *Server) updateWorkspace(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID          string             `json:"id"`
		Name        string             `json:"name"`
		Kind        string             `json:"kind"`
		Description string             `json:"description"`
		Identifiers []osint.Identifier `json:"identifiers"`
		Archived    bool               `json:"archived"`
		Operator    string             `json:"operator"`
	}
	if !decode(w, r, &b) {
		return
	}
	ws, err := osint.UpdateWorkspace(s.Home, osint.Workspace{
		ID:          b.ID,
		Name:        b.Name,
		Kind:        b.Kind,
		Description: b.Description,
		Identifiers: b.Identifiers,
		Archived:    b.Archived,
	}, osint.ActorUser+operator(b.Operator))
	if err != nil {
		osintErr(w, err)
		return
	}
	writeJSON(w, 200, ws)
}

func (s *Server) getNotes(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if !osint.ValidWSID(id) {
		writeErr(w, 400, "invalid workspace id")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "notes": osint.Notes(s.Home, id)})
}

func (s *Server) saveNotes(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID       string `json:"id"`
		Notes    string `json:"notes"`
		Operator string `json:"operator"`
	}
	if !decode(w, r, &b) {
		return
	}
	if err := osint.SaveNotes(s.Home, b.ID, b.Notes, osint.ActorUser+operator(b.Operator)); err != nil {
		osintErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) correlate(w http.ResponseWriter, r *http.Request) {
	ids, seeds := s.caseIDsForQuery(r)
	g := osint.BuildGraph(s.Home, ids, seeds)
	writeJSON(w, 200, g)
}

func (s *Server) breachIntel(w http.ResponseWriter, r *http.Request) {
	ids, _ := s.caseIDsForQuery(r)
	sum := osint.CollectBreachSummary(s.Home, ids)
	writeJSON(w, 200, map[string]any{
		"summary":         sum,
		"hibp_configured": s.Engine.GetKeys().HIBP != "",
	})
}

func (s *Server) paymentIntel(w http.ResponseWriter, r *http.Request) {
	ids, _ := s.caseIDsForQuery(r)
	writeJSON(w, 200, osint.CollectPaymentSummary(s.Home, ids))
}

func (s *Server) paymentCheckOffline(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Value string `json:"value"`
	}
	if !decode(w, r, &b) {
		return
	}
	v := strings.TrimSpace(b.Value)
	if v == "" {
		writeErr(w, 400, "enter an IBAN or BIC/SWIFT code")
		return
	}
	if osint.ValidIBAN(v) || len(osint.CleanIBAN(v)) >= 15 {
		writeJSON(w, 200, map[string]any{"kind": "iban", "result": osint.AnalyzeIBAN(v)})
		return
	}
	writeJSON(w, 200, map[string]any{"kind": "bic", "result": osint.AnalyzeBIC(v)})
}

func (s *Server) usage(w http.ResponseWriter, r *http.Request) {
	ids, _ := s.caseIDsForQuery(r)
	writeJSON(w, 200, s.Engine.Usage(ids))
}

func (s *Server) getKeys(w http.ResponseWriter, r *http.Request) {
	k := s.Engine.GetKeys()
	writeJSON(w, 200, map[string]any{
		"hibp_configured": k.HIBP != "",
	})
}

func (s *Server) saveKeys(w http.ResponseWriter, r *http.Request) {
	var b struct {
		HIBP  string `json:"hibp"`
		Clear bool   `json:"clear"`
	}
	if !decode(w, r, &b) {
		return
	}
	if err := s.Engine.SaveKeys(osintagent.Keys{HIBP: b.HIBP}, b.Clear); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hibp_configured": s.Engine.GetKeys().HIBP != ""})
}
