package osintagent

import (
	"context"
	"strings"
	"testing"

	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
)

func TestRoleIsolationBlocksCrossRoleTools(t *testing.T) {
	home := t.TempDir()
	s, err := osint.OpenCase(home, "Role test", "Check example.com", "Authorised internal review ref 42.", []string{"example.com"}, "user:tester")
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	st, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Opposing counsel (antagonist) must never be able to collect.
	opp := &Exec{Home: home, CaseID: st.ID, Role: RoleOpposing}
	res, ok := opp.Call(context.Background(), "osint_fetch", map[string]any{"url": "https://example.com"})
	if ok || !strings.Contains(res, "tool_not_permitted") {
		t.Fatalf("expected opposing_counsel osint_fetch to be blocked, got ok=%v res=%q", ok, res)
	}

	// Lead must not be able to raise antagonist objections.
	lead := &Exec{Home: home, CaseID: st.ID, Role: RoleLead}
	res, ok = lead.Call(context.Background(), "osint_object", map[string]any{"text": "self objection"})
	if ok || !strings.Contains(res, "tool_not_permitted") {
		t.Fatalf("expected lead osint_object to be blocked, got ok=%v res=%q", ok, res)
	}
}

func TestAutoConcurrencySequentialForLocalModels(t *testing.T) {
	e := NewEngine(t.TempDir())
	_ = e.SaveSettings(Settings{Model: "qwen3:8b", Provider: "ollama", MaxParallel: 0})
	n, localAuto := e.EffectiveConcurrency()
	if n != 1 || !localAuto {
		t.Fatalf("expected (1, true) for local ollama model, got (%d, %v)", n, localAuto)
	}

	_ = e.SaveSettings(Settings{Model: "gpt-5-mini", Provider: "openai", MaxParallel: 0})
	n, localAuto = e.EffectiveConcurrency()
	if n != maxParallel || localAuto {
		t.Fatalf("expected (%d, false) for cloud model, got (%d, %v)", maxParallel, n, localAuto)
	}
}
