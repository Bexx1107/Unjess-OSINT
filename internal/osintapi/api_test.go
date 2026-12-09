package osintapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
)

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
	// Stop background turn started by follow-up so TempDir cleanup is clean.
	srv.Engine.Abort(st.ID)

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if resp["plan_approved"] != true || resp["phase"] != "collect" {
		t.Fatalf("expected approved collect phase, got approved=%v phase=%v", resp["plan_approved"], resp["phase"])
	}
}
