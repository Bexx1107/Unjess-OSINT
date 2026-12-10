package osintagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Bexx1107/Unjess-OSINT/internal/config"
	"github.com/Bexx1107/Unjess-OSINT/internal/llm"
	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
)

const (
	leadMaxSteps     = 40
	agentMaxSteps    = 30
	maxParallel      = 3
	maxToolMsgBytes  = 16000
	maxSavedToolMsg  = 4000
	maxAgentsPerCall = 8
)

// ToolEvent is one tool call shown in the investigation feed.
type ToolEvent struct {
	ID       string  `json:"id"`
	Agent    string  `json:"agent"`
	Tool     string  `json:"tool"`
	Args     string  `json:"args"`
	Result   string  `json:"result,omitempty"`
	OK       bool    `json:"ok"`
	Status   string  `json:"status"` // running | done | error
	Started  string  `json:"started"`
	Duration float64 `json:"duration_s"`
}

// AgentRun is one specialist agent run.
type AgentRun struct {
	ID       string       `json:"id"`
	Role     string       `json:"role"`
	Label    string       `json:"label"`
	Model    string       `json:"model,omitempty"`
	Task     string       `json:"task"`
	Status   string       `json:"status"` // queued | running | done | error | aborted
	Action   string       `json:"action"`
	Text     string       `json:"text"`
	Result   string       `json:"result"`
	Steps    []*ToolEvent `json:"steps"`
	Started  string       `json:"started"`
	Duration float64      `json:"duration_s"`
}

// Question is an ask_user prompt waiting for the investigator.
type Question struct {
	ID        string           `json:"id"`
	Questions []map[string]any `json:"questions"`
}

// Turn is the live state of an investigation turn.
type Turn struct {
	mu       sync.Mutex
	CaseID   string       `json:"case_id"`
	Running  bool         `json:"running"`
	Prompt   string       `json:"prompt"`
	Text     string       `json:"text"`
	Thinking string       `json:"thinking"`
	Action   string       `json:"action"`
	Tools    []*ToolEvent `json:"tools"`
	Agents   []*AgentRun  `json:"agents"`
	Question *Question    `json:"question,omitempty"`
	Error    string       `json:"error,omitempty"`
	Started  string       `json:"started"`
	answerCh chan string
	cancel   context.CancelFunc
}

// Entry is one item of the saved investigation transcript.
type Entry struct {
	Role   string       `json:"role"` // investigator | lead
	Actor  string       `json:"actor,omitempty"`
	Text   string       `json:"text"`
	Time   string       `json:"time"`
	Tools  []*ToolEvent `json:"tools,omitempty"`
	Agents []*AgentRun  `json:"agents,omitempty"`
	Error  string       `json:"error,omitempty"`
}

type conversation struct {
	History []llm.Message `json:"history"`
	Log     []Entry       `json:"log"`
}

// Settings for the OSINT harness (model choice and concurrency). API keys come
// from the shared provider configuration.
type Settings struct {
	Model         string `json:"model"`
	Provider      string `json:"provider"`
	AgentModel    string `json:"agent_model,omitempty"`    // empty or "inherit" = same as lead
	AgentProvider string `json:"agent_provider,omitempty"` // optional provider for agent_model
	MaxParallel   int    `json:"max_parallel,omitempty"`   // 0 = auto (1 for local models, 3 for cloud)
	Effort        string `json:"reasoning_effort"`
}

func isLocalProvider(prov string) bool {
	switch strings.ToLower(strings.TrimSpace(prov)) {
	case "ollama", "llamacpp", "lmstudio", "llama.cpp", "lm studio", "ollama (local)", "ollama local":
		return true
	}
	return false
}

// EffectiveConcurrency returns how many specialist agents may run at once.
func (e *Engine) EffectiveConcurrency() (int, bool) {
	s := e.GetSettings()
	if s.MaxParallel > 0 {
		n := s.MaxParallel
		if n > maxAgentsPerCall {
			n = maxAgentsPerCall
		}
		return n, false
	}
	_, prov := e.modelForRole(RoleCollector)
	if isLocalProvider(prov) {
		return 1, true
	}
	return maxParallel, false
}

func (e *Engine) modelForRole(role string) (string, string) {
	cfg := config.LoadConfig()
	s := e.GetSettings()
	model, provider := s.Model, s.Provider
	if role != RoleLead && strings.TrimSpace(s.AgentModel) != "" && !strings.EqualFold(s.AgentModel, "inherit") {
		model, provider = s.AgentModel, s.AgentProvider
	}
	if model == "" && cfg != nil {
		model, provider = cfg.Model, cfg.Provider
	}
	return model, llm.DetectProvider(model, provider)
}

// Engine runs investigations.
type Engine struct {
	Home string
	mu   sync.Mutex
	set  Settings
	live map[string]*Turn
}

// NewEngine creates an engine whose cases live under <home>/.unjess-osint.
func NewEngine(home string) *Engine {
	e := &Engine{Home: home, live: map[string]*Turn{}}
	e.loadSettings()
	return e
}

func (e *Engine) settingsPath() string { return filepath.Join(osint.Root(e.Home), "settings.json") }

func (e *Engine) loadSettings() {
	b, err := os.ReadFile(e.settingsPath())
	if err == nil {
		_ = json.Unmarshal(b, &e.set)
	}
	if e.set.Model == "" {
		if c := config.LoadConfig(); c != nil {
			e.set.Model, e.set.Provider = c.Model, c.Provider
		}
	}
}

// GetSettings returns the current settings.
func (e *Engine) GetSettings() Settings {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.set
}

// SaveSettings stores the model choice.
func (e *Engine) SaveSettings(s Settings) error {
	e.mu.Lock()
	e.set = s
	e.mu.Unlock()
	if err := os.MkdirAll(osint.Root(e.Home), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(e.settingsPath(), b, 0o644)
}

func rid(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func now() string { return time.Now().Format(time.RFC3339) }

func (e *Engine) chatOptions(role, system string, msgs []llm.Message, tools []map[string]any) llm.ChatOptions {
	cfg := config.LoadConfig()
	s := e.GetSettings()
	model, provider := e.modelForRole(role)
	opts := llm.ChatOptions{
		Model: model, Provider: provider,
		SystemPrompt: system, Messages: msgs, Tools: tools,
		ReasoningEffort: s.Effort,
	}
	if cfg != nil {
		opts.TimeoutSec = cfg.LLMTimeout
		opts.MaxTokens = cfg.MaxTokensPerMessage
		opts.ContextWindowOverride = cfg.ContextWindowOverride
		if opts.ReasoningEffort == "" {
			opts.ReasoningEffort = cfg.ReasoningEffort
		}
		opts.OllamaBaseURL = cfg.OllamaBaseURL
		opts.OllamaAPIBaseURL = cfg.OllamaAPIBaseURL
		opts.APIKeys = cfg.APIKeys
		opts.BaseURLs = map[string]string{
			"ollama": cfg.OllamaBaseURL, "ollama-api": cfg.OllamaAPIBaseURL,
			"llamacpp": cfg.LlamaCppBaseURL, "lmstudio": cfg.LMStudioBaseURL,
			"kimi": cfg.KimiBaseURL, "qwen": cfg.QwenBaseURL,
		}
	}
	return opts
}

func callLLM(ctx context.Context, opts llm.ChatOptions, cb llm.StreamCallbacks, onRetry func(string)) (*llm.ChatResult, error) {
	var res *llm.ChatResult
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		res, err = llm.ChatStream(ctx, opts, cb)
		if err == nil || ctx.Err() != nil {
			return res, err
		}
		low := strings.ToLower(err.Error())
		if !(llm.IsTransientLLMError(err) || strings.Contains(low, "429") || strings.Contains(low, "rate limit")) {
			return res, err
		}
		wait := time.Duration(2*(attempt+1)) * time.Second
		if onRetry != nil {
			onRetry(fmt.Sprintf("Model busy, retrying in %v...", wait))
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return res, err
}

func (e *Engine) convPath(caseID string) (string, error) {
	s, err := osint.OpenStore(e.Home, caseID)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.Dir, "conversation.json"), nil
}

func (e *Engine) loadConv(caseID string) conversation {
	var c conversation
	if p, err := e.convPath(caseID); err == nil {
		if b, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(b, &c)
		}
	}
	return c
}

func (e *Engine) saveConv(caseID string, c conversation) {
	p, err := e.convPath(caseID)
	if err != nil {
		return
	}
	for i := range c.History {
		if c.History[i].Role == "tool" && len(c.History[i].Content) > maxSavedToolMsg {
			c.History[i].Content = c.History[i].Content[:maxSavedToolMsg] + "\n...[truncated in saved history; re-read with osint_status or osint_evidence_read]"
		}
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, p)
	}
}

// Transcript returns the saved investigation log for a case.
func (e *Engine) Transcript(caseID string) []Entry {
	c := e.loadConv(caseID)
	if c.Log == nil {
		return []Entry{}
	}
	return c.Log
}

// Live returns a copy of the live turn for a case (nil when idle).
func (e *Engine) Live(caseID string) map[string]any {
	e.mu.Lock()
	t := e.live[caseID]
	e.mu.Unlock()
	if t == nil {
		return map[string]any{"running": false}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	b, _ := json.Marshal(t)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// ErrBusy is returned when a turn is already running for the case.
var ErrBusy = errors.New("the agents are still working on this case; wait or stop them")

// Send starts a lead-investigator turn with the investigator's message.
func (e *Engine) Send(caseID, text, operator string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return errors.New("message is empty")
	}
	s, err := osint.OpenStore(e.Home, caseID)
	if err != nil {
		return err
	}
	if _, err := s.Load(); err != nil {
		return err
	}
	e.mu.Lock()
	if t := e.live[caseID]; t != nil && t.Running {
		e.mu.Unlock()
		return ErrBusy
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Turn{CaseID: caseID, Running: true, Prompt: text, Started: now(), cancel: cancel, Action: "Thinking..."}
	e.live[caseID] = t
	e.mu.Unlock()

	actor := osint.ActorUser + operator
	_, _ = s.Log.Append("investigator_message", actor, map[string]any{"sha256": osint.HashBytes([]byte(text)), "bytes": len(text), "text": clip(text, 4000)})
	go e.runLead(ctx, s, t, text, actor)
	return nil
}

// Abort stops the running turn for a case.
func (e *Engine) Abort(caseID string) bool {
	e.mu.Lock()
	t := e.live[caseID]
	e.mu.Unlock()
	if t == nil || !t.Running {
		return false
	}
	t.mu.Lock()
	if t.cancel != nil {
		t.cancel()
	}
	t.mu.Unlock()
	return true
}

// Answer delivers the investigator's answer to a pending ask_user.
func (e *Engine) Answer(caseID, answer string) error {
	e.mu.Lock()
	t := e.live[caseID]
	e.mu.Unlock()
	if t == nil {
		return errors.New("no question is waiting")
	}
	t.mu.Lock()
	ch := t.answerCh
	t.mu.Unlock()
	if ch == nil {
		return errors.New("no question is waiting")
	}
	select {
	case ch <- answer:
		return nil
	default:
		return errors.New("the question was already answered")
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "...[truncated]"
	}
	return s
}

func argPreview(args map[string]any) string {
	b, _ := json.Marshal(args)
	return clip(string(b), 600)
}

func toolNamesOf(tcs []llm.ToolCall) []string {
	if len(tcs) == 0 {
		return nil
	}
	out := make([]string, 0, len(tcs))
	for _, tc := range tcs {
		out = append(out, tc.Name)
	}
	return out
}

func (e *Engine) logLLMCall(s *osint.Store, caseID, agentLabel, role, model, provider string, res *llm.ChatResult, secs float64) {
	tNames := toolNamesOf(res.ToolCalls)
	tChars := len(res.Thinking)
	tSHA := ""
	tPrev := ""
	if tChars > 0 {
		tSHA = osint.HashBytes([]byte(res.Thinking))
		tPrev = clip(strings.TrimSpace(res.Thinking), 600)
	}
	e.recordUsage(UsageRecord{
		Case: caseID, Agent: agentLabel, Role: role, Model: model, Provider: provider,
		In: res.InputTokens, Out: res.OutputTokens, Tools: len(res.ToolCalls), ToolNames: tNames,
		ThinkingChars: tChars, ThinkingSHA256: tSHA, ThinkingPreview: tPrev, ReplyChars: len(res.Content), Seconds: secs,
	})
	_, _ = s.Log.Append("llm_call", "agent:"+agentLabel, map[string]any{
		"role": role, "model": model, "provider": provider,
		"tokens_in": res.InputTokens, "tokens_out": res.OutputTokens,
		"tools": tNames, "thinking_chars": tChars, "thinking_sha256": tSHA,
		"reply_chars": len(res.Content), "reply_sha256": osint.HashBytes([]byte(res.Content)),
		"seconds": secs,
	})
}

func (e *Engine) runLead(ctx context.Context, s *osint.Store, t *Turn, text, actor string) {
	conv := e.loadConv(t.CaseID)
	msgs := append(conv.History, llm.Message{Role: "user", Content: text})
	exec := &Exec{Home: e.Home, CaseID: t.CaseID, Role: RoleLead, HIBPKey: e.GetKeys().HIBP}
	var finalText string
	var turnErr string

	defer func() {
		if r := recover(); r != nil {
			turnErr = fmt.Sprintf("internal error: %v", r)
		}
		t.mu.Lock()
		if ctx.Err() != nil && turnErr == "" {
			turnErr = "stopped by the investigator"
		}
		t.Running, t.Action, t.Question, t.answerCh = false, "", nil, nil
		t.Error = turnErr
		entry := Entry{Role: "lead", Actor: "agent:lead", Text: strings.TrimSpace(t.Text), Time: now(), Tools: t.Tools, Agents: t.Agents, Error: turnErr}
		t.mu.Unlock()
		conv.History = msgs
		conv.Log = append(conv.Log, Entry{Role: "investigator", Actor: actor, Text: text, Time: t.Started}, entry)
		e.saveConv(t.CaseID, conv)
		_, _ = s.Log.Append("lead_reply", "agent:lead", map[string]any{"sha256": osint.HashBytes([]byte(entry.Text)), "bytes": len(entry.Text), "error": turnErr, "text": clip(entry.Text, 4000)})
		_ = finalText
	}()

	for step := 0; step < leadMaxSteps; step++ {
		if ctx.Err() != nil {
			return
		}
		opts := e.chatOptions(RoleLead, leadPrompt(e.Home, t.CaseID), msgs, ToolDefs(RoleLead))
		t.mu.Lock()
		if t.Text != "" && !strings.HasSuffix(t.Text, "\n\n") {
			t.Text += "\n\n"
		}
		t.Action = "Thinking..."
		t.mu.Unlock()
		callStart := time.Now()
		res, err := callLLM(ctx, opts, llm.StreamCallbacks{
			OnText:     func(c string) { t.mu.Lock(); t.Text += c; t.mu.Unlock() },
			OnThinking: func(c string) { t.mu.Lock(); t.Thinking += c; t.mu.Unlock() },
			OnToolStream: func(name string, _ int, _ string) {
				t.mu.Lock()
				t.Action = "Preparing " + name + "..."
				t.mu.Unlock()
			},
		}, func(m string) { t.mu.Lock(); t.Action = m; t.mu.Unlock() })
		if err != nil {
			if ctx.Err() == nil {
				turnErr = "model error: " + err.Error()
			}
			return
		}
		e.logLLMCall(s, t.CaseID, "lead", RoleLead, opts.Model, opts.Provider, res, time.Since(callStart).Seconds())
		msgs = append(msgs, llm.Message{Role: "assistant", Content: res.Content, Thinking: res.Thinking, ToolCalls: res.ToolCalls, ThoughtSignature: res.ThoughtSignature, RawParts: res.RawParts})
		if len(res.ToolCalls) == 0 {
			finalText = res.Content
			return
		}
		for _, tc := range res.ToolCalls {
			if ctx.Err() != nil {
				msgs = append(msgs, llm.Message{Role: "tool", ToolCallID: tc.ID, ToolName: tc.Name, Content: "Stopped by the investigator."})
				continue
			}
			ev := &ToolEvent{ID: rid(4), Agent: "lead", Tool: tc.Name, Args: argPreview(tc.Arguments), Status: "running", Started: now()}
			t.mu.Lock()
			t.Tools = append(t.Tools, ev)
			t.Action = "Running " + tc.Name + "..."
			t.mu.Unlock()
			start := time.Now()
			var out string
			var ok bool
			switch tc.Name {
			case "ask_user":
				out, ok = e.askUser(ctx, s, t, tc.Arguments)
			case "run_agents":
				out, ok = e.runAgents(ctx, s, t, tc.Arguments)
				exec.logCall(tc.Name, tc.Arguments, out, ok)
			default:
				out, ok = exec.Call(ctx, tc.Name, tc.Arguments)
			}
			t.mu.Lock()
			ev.Result, ev.OK, ev.Duration = clip(out, 3000), ok, time.Since(start).Seconds()
			ev.Status = map[bool]string{true: "done", false: "error"}[ok]
			t.mu.Unlock()
			msgs = append(msgs, llm.Message{Role: "tool", ToolCallID: tc.ID, ToolName: tc.Name, Content: clip(out, maxToolMsgBytes)})
		}
	}
	turnErr = fmt.Sprintf("stopped after %d steps; send a message to continue", leadMaxSteps)
}

func (e *Engine) askUser(ctx context.Context, s *osint.Store, t *Turn, args map[string]any) (string, bool) {
	var qs []map[string]any
	if raw, ok := args["questions"].([]any); ok {
		for _, q := range raw {
			if m, ok := q.(map[string]any); ok {
				qs = append(qs, m)
			}
		}
	}
	if len(qs) == 0 {
		return "Error: questions is required", false
	}
	ch := make(chan string, 1)
	t.mu.Lock()
	t.Question = &Question{ID: rid(4), Questions: qs}
	t.answerCh = ch
	t.Action = "Waiting for your answer"
	t.mu.Unlock()
	b, _ := json.Marshal(qs)
	_, _ = s.Log.Append("question_asked", "agent:lead", map[string]any{"questions": clip(string(b), 4000)})
	select {
	case ans := <-ch:
		t.mu.Lock()
		t.Question, t.answerCh = nil, nil
		t.mu.Unlock()
		_, _ = s.Log.Append("question_answered", osint.ActorUser+"investigator", map[string]any{"answer": clip(ans, 4000), "sha256": osint.HashBytes([]byte(ans))})
		if strings.TrimSpace(ans) == "" {
			return "The investigator skipped the question. Do not assume an answer.", true
		}
		return "Investigator's answer:\n" + ans, true
	case <-ctx.Done():
		return "Stopped by the investigator.", false
	}
}

func (e *Engine) runAgents(ctx context.Context, s *osint.Store, t *Turn, args map[string]any) (string, bool) {
	type spec struct {
		Role string `json:"role"`
		Task string `json:"task"`
	}
	var specs []spec
	if err := decodeArg(args, "agents", &specs); err != nil || len(specs) == 0 {
		return "Error: agents must be a non-empty array of {role, task}", false
	}
	if len(specs) > maxAgentsPerCall {
		return fmt.Sprintf("Error: at most %d agents per call", maxAgentsPerCall), false
	}
	counts := map[string]int{}
	t.mu.Lock()
	for _, a := range t.Agents {
		counts[a.Role]++
	}
	var runs []*AgentRun
	for _, sp := range specs {
		role := strings.ToLower(strings.TrimSpace(sp.Role))
		if !ValidRole(role) {
			t.mu.Unlock()
			return fmt.Sprintf("Error: unknown role %q; use one of %s", sp.Role, strings.Join(SpawnableRoles, ", ")), false
		}
		counts[role]++
		r := &AgentRun{ID: rid(4), Role: role, Label: fmt.Sprintf("%s-%d", role, counts[role]), Task: strings.TrimSpace(sp.Task), Status: "queued", Started: now()}
		runs = append(runs, r)
		t.Agents = append(t.Agents, r)
	}
	limit, localAuto := e.EffectiveConcurrency()
	if limit == 1 {
		if localAuto {
			t.Action = fmt.Sprintf("Running %d agent(s) sequentially (local model)...", len(runs))
		} else {
			t.Action = fmt.Sprintf("Running %d agent(s) sequentially...", len(runs))
		}
	} else {
		t.Action = fmt.Sprintf("Running %d agent(s) (up to %d at once)...", len(runs), limit)
	}
	t.mu.Unlock()

	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for _, r := range runs {
		wg.Add(1)
		go func(r *AgentRun) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				t.mu.Lock()
				r.Status = "aborted"
				t.mu.Unlock()
				return
			}
			defer func() { <-sem }()
			e.runAgent(ctx, s, t, r)
		}(r)
	}
	wg.Wait()

	var sb strings.Builder
	allOK := true
	t.mu.Lock()
	for _, r := range runs {
		fmt.Fprintf(&sb, "### %s (%s)\nStatus: %s\n%s\n\n", r.Label, r.Role, r.Status, r.Result)
		if r.Status != "done" {
			allOK = false
		}
	}
	t.mu.Unlock()
	return sb.String(), allOK
}

func (e *Engine) runAgent(ctx context.Context, s *osint.Store, t *Turn, r *AgentRun) {
	agModel, _ := e.modelForRole(r.Role)
	t.mu.Lock()
	r.Status, r.Action, r.Model = "running", "Starting...", agModel
	t.mu.Unlock()
	start := time.Now()
	_, _ = s.Log.Append("agent_started", "agent:lead", map[string]any{"agent": r.Label, "role": r.Role, "task": clip(r.Task, 4000)})
	exec := &Exec{Home: e.Home, CaseID: t.CaseID, Role: r.Role, Label: r.Label, HIBPKey: e.GetKeys().HIBP}
	msgs := []llm.Message{{Role: "user", Content: r.Task}}
	status, result := "error", ""
	defer func() {
		if rec := recover(); rec != nil {
			status, result = "error", fmt.Sprintf("internal error: %v", rec)
		}
		t.mu.Lock()
		r.Status, r.Result, r.Action, r.Duration = status, result, "", time.Since(start).Seconds()
		t.mu.Unlock()
		_, _ = s.Log.Append("agent_finished", "agent:"+r.Label, map[string]any{"status": status, "result_sha256": osint.HashBytes([]byte(result)), "result": clip(result, 4000)})
	}()
	for step := 0; step < agentMaxSteps; step++ {
		if ctx.Err() != nil {
			status, result = "aborted", "Stopped by the investigator."
			return
		}
		opts := e.chatOptions(r.Role, agentPrompt(r.Role, e.Home, t.CaseID, r.Task), msgs, ToolDefs(r.Role))
		t.mu.Lock()
		r.Action = "Thinking..."
		t.mu.Unlock()
		callStart := time.Now()
		res, err := callLLM(ctx, opts, llm.StreamCallbacks{
			OnText: func(c string) { t.mu.Lock(); r.Text += c; t.mu.Unlock() },
		}, func(m string) { t.mu.Lock(); r.Action = m; t.mu.Unlock() })
		if err != nil {
			if ctx.Err() != nil {
				status, result = "aborted", "Stopped by the investigator."
			} else {
				result = "model error: " + err.Error()
			}
			return
		}
		e.logLLMCall(s, t.CaseID, r.Label, r.Role, opts.Model, opts.Provider, res, time.Since(callStart).Seconds())
		msgs = append(msgs, llm.Message{Role: "assistant", Content: res.Content, Thinking: res.Thinking, ToolCalls: res.ToolCalls, ThoughtSignature: res.ThoughtSignature, RawParts: res.RawParts})
		if len(res.ToolCalls) == 0 {
			status, result = "done", strings.TrimSpace(res.Content)
			return
		}
		for _, tc := range res.ToolCalls {
			ev := &ToolEvent{ID: rid(4), Agent: r.Label, Tool: tc.Name, Args: argPreview(tc.Arguments), Status: "running", Started: now()}
			t.mu.Lock()
			r.Steps = append(r.Steps, ev)
			r.Action = "Running " + tc.Name + "..."
			t.mu.Unlock()
			st := time.Now()
			out, ok := exec.Call(ctx, tc.Name, tc.Arguments)
			t.mu.Lock()
			ev.Result, ev.OK, ev.Duration = clip(out, 2000), ok, time.Since(st).Seconds()
			ev.Status = map[bool]string{true: "done", false: "error"}[ok]
			t.mu.Unlock()
			msgs = append(msgs, llm.Message{Role: "tool", ToolCallID: tc.ID, ToolName: tc.Name, Content: clip(out, maxToolMsgBytes)})
		}
	}
	status, result = "error", fmt.Sprintf("stopped after %d steps without finishing", agentMaxSteps)
}
