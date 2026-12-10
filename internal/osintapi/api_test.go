package osintapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
)

func stopAndWait(t *testing.T, srv *Server, caseID string) {
	t.Helper()
	srv.Engine.Abort(caseID)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if lv := srv.Engine.Live(caseID); lv["running"] != true {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestLocalOnlyRejectsCrossOrigin(t *testing.T) {
	srv := New("127.0.0.1", 9771, t.TempDir())
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9771/api/gate/approve-plan", bytes.NewBufferString(`{}`))
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	okReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9771/api/health", nil)
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for localhost /api/health, got %d", okRec.Code)
	}
}

func TestGateApprovePlanEndToEnd(t *testing.T) {
	home := t.TempDir()
	s, err := osint.OpenCase(home, "API gate test", "Check example.com", "Authorised internal review ref 99.", []string{"example.com"}, "user:tester")
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	st, err := s.ProposePlan("agent:lead", []osint.PlanStep{{Check: "DNS", Collector: "dns", Target: "example.com"}}, nil)
	if err != nil {
		t.Fatalf("ProposePlan: %v", err)
	}

	srv := New("127.0.0.1", 9771, home)
	body, _ := json.Marshal(map[string]any{"id": st.ID, "digest": st.PlanDigest, "name": "tester"})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9771/api/gate/approve-plan", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	// Stop background turn started by follow-up and wait for its defer to finish before TempDir cleanup.
	stopAndWait(t, srv, st.ID)

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if resp["plan_approved"] != true || resp["phase"] != "collect" {
		t.Fatalf("expected approved collect phase, got approved=%v phase=%v", resp["plan_approved"], resp["phase"])
	}
}

func TestGateSurfacesFollowUpErrorWhenBusy(t *testing.T) {
	home := t.TempDir()
	s, err := osint.OpenCase(home, "Busy gate test", "Check example.com", "Authorised internal review ref 101.", []string{"example.com"}, "user:tester")
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	st, err := s.ProposePlan("agent:lead", []osint.PlanStep{{Check: "DNS", Collector: "dns", Target: "example.com"}}, nil)
	if err != nil {
		t.Fatalf("ProposePlan: %v", err)
	}
	if _, err := s.ApprovePlan("user:tester", st.PlanDigest, ""); err != nil {
		t.Fatalf("ApprovePlan: %v", err)
	}
	if _, err := s.CaptureEvidence("agent:collector-1", osint.EvidenceRecord{Name: "dns.json", Kind: osint.KindDNS, MediaType: "application/json"}, []byte(`{"domain":"example.com"}`)); err != nil {
		t.Fatalf("CaptureEvidence: %v", err)
	}

	srv := New("127.0.0.1", 9771, home)
	// Start a turn so the engine is busy when the gate fires.
	if err := srv.Engine.Send(st.ID, "working turn", "tester"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	defer stopAndWait(t, srv, st.ID)

	body, _ := json.Marshal(map[string]any{"id": st.ID, "to": "challenge", "name": "tester"})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9771/api/gate/advance", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if resp["phase"] != "challenge" {
		t.Fatalf("expected phase=challenge, got %v", resp["phase"])
	}
	if fe, _ := resp["follow_up_error"].(string); fe == "" {
		t.Fatal("expected follow_up_error to be surfaced when Engine.Send hits ErrBusy")
	}
}

func TestOpenCaseAutoCreatesWorkspace(t *testing.T) {
	home := t.TempDir()
	srv := New("127.0.0.1", 9771, home)

	body, _ := json.Marshal(map[string]any{
		"title":        "Acme Corp check",
		"question":     "Check acme.example public footprint",
		"legal_basis":  "Authorised vendor due diligence ref 42.",
		"scope":        []string{"acme.example", "*"},
		"investigator": "tester",
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9771/api/case/open", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if caseID, _ := resp["id"].(string); caseID != "" {
		stopAndWait(t, srv, caseID)
	}
	wsID, _ := resp["workspace"].(string)
	if !strings.HasPrefix(wsID, "WS-") {
		t.Fatalf("expected auto-created workspace ID starting with WS-, got %q", wsID)
	}
	ws, err := osint.LoadWorkspace(home, wsID)
	if err != nil {
		t.Fatalf("LoadWorkspace(%q): %v", wsID, err)
	}
	if ws.Name != "Acme Corp check" {
		t.Fatalf("expected workspace name %q, got %q", "Acme Corp check", ws.Name)
	}
	if len(ws.Identifiers) != 1 || ws.Identifiers[0].Value != "acme.example" {
		t.Fatalf("expected 1 non-wildcard identifier acme.example, got %+v", ws.Identifiers)
	}
}
