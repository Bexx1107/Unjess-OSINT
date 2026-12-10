package osintagent

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
)

// Keys are optional provider API keys. They are stored with owner-only
// permissions, sent only in request headers, and never logged or captured.
type Keys struct {
	HIBP string `json:"hibp,omitempty"`
}

var keysMu sync.Mutex

func (e *Engine) keysPath() string { return filepath.Join(osint.Root(e.Home), "keys.json") }

// GetKeys returns the stored keys.
func (e *Engine) GetKeys() Keys {
	keysMu.Lock()
	defer keysMu.Unlock()
	var k Keys
	if b, err := os.ReadFile(e.keysPath()); err == nil {
		_ = json.Unmarshal(b, &k)
	}
	if k.HIBP == "" {
		k.HIBP = os.Getenv("HIBP_API_KEY")
	}
	return k
}

// SaveKeys stores keys. Empty fields leave the stored value unchanged unless
// clear is set.
func (e *Engine) SaveKeys(in Keys, clear bool) error {
	cur := e.GetKeys()
	keysMu.Lock()
	defer keysMu.Unlock()
	if in.HIBP != "" || clear {
		cur.HIBP = strings.TrimSpace(in.HIBP)
	}
	if err := os.MkdirAll(osint.Root(e.Home), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cur, "", "  ")
	return os.WriteFile(e.keysPath(), b, 0o600)
}

// UsageRecord is one model call.
type UsageRecord struct {
	Time            string   `json:"time"`
	Case            string   `json:"case"`
	Agent           string   `json:"agent"`
	Role            string   `json:"role"`
	Model           string   `json:"model"`
	Provider        string   `json:"provider"`
	In              int      `json:"in"`
	Out             int      `json:"out"`
	Tools           int      `json:"tools"`
	ToolNames       []string `json:"tool_names,omitempty"`
	ThinkingChars   int      `json:"thinking_chars,omitempty"`
	ThinkingSHA256  string   `json:"thinking_sha256,omitempty"`
	ThinkingPreview string   `json:"thinking_preview,omitempty"`
	ReplyChars      int      `json:"reply_chars,omitempty"`
	Seconds         float64  `json:"seconds"`
}

var usageMu sync.Mutex

func (e *Engine) recordUsage(r UsageRecord) {
	s, err := osint.OpenStore(e.Home, r.Case)
	if err != nil {
		return
	}
	r.Time = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.Marshal(r)
	usageMu.Lock()
	defer usageMu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.Dir, "usage.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// UsageTotals aggregates usage.
type UsageTotals struct {
	Calls   int     `json:"calls"`
	In      int     `json:"tokens_in"`
	Out     int     `json:"tokens_out"`
	Tools   int     `json:"tool_calls"`
	Seconds float64 `json:"model_seconds"`
}

func (t *UsageTotals) add(r UsageRecord) {
	t.Calls++
	t.In += r.In
	t.Out += r.Out
	t.Tools += r.Tools
	t.Seconds += r.Seconds
}

// UsageReport is usage across a set of cases.
type UsageReport struct {
	Total   UsageTotals             `json:"total"`
	ByCase  map[string]*UsageTotals `json:"by_case"`
	ByRole  map[string]*UsageTotals `json:"by_role"`
	ByModel map[string]*UsageTotals `json:"by_model"`
	ByDay   []DayUsage              `json:"by_day"`
	Network NetworkUsage            `json:"network"`
	Recent  []UsageRecord           `json:"recent"`
}

// DayUsage is per-day token use.
type DayUsage struct {
	Day string `json:"day"`
	In  int    `json:"tokens_in"`
	Out int    `json:"tokens_out"`
}

// NetworkUsage summarises collection activity from the custody logs.
type NetworkUsage struct {
	Artifacts int            `json:"artifacts"`
	Bytes     int64          `json:"bytes"`
	ToolCalls int            `json:"tool_calls"`
	Blocked   int            `json:"guardrail_blocks"`
	ByKind    map[string]int `json:"artifacts_by_kind"`
}

// Usage aggregates model and collection usage for cases.
func (e *Engine) Usage(caseIDs []string) *UsageReport {
	rep := &UsageReport{ByCase: map[string]*UsageTotals{}, ByRole: map[string]*UsageTotals{}, ByModel: map[string]*UsageTotals{}, Network: NetworkUsage{ByKind: map[string]int{}}}
	days := map[string]*DayUsage{}
	get := func(m map[string]*UsageTotals, k string) *UsageTotals {
		if m[k] == nil {
			m[k] = &UsageTotals{}
		}
		return m[k]
	}
	var all []UsageRecord
	for _, id := range caseIDs {
		s, err := osint.OpenStore(e.Home, id)
		if err != nil {
			continue
		}
		if f, err := os.Open(filepath.Join(s.Dir, "usage.jsonl")); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 1<<20)
			for sc.Scan() {
				var r UsageRecord
				if json.Unmarshal(sc.Bytes(), &r) != nil {
					continue
				}
				all = append(all, r)
				rep.Total.add(r)
				get(rep.ByCase, id).add(r)
				get(rep.ByRole, r.Role).add(r)
				get(rep.ByModel, r.Model).add(r)
				day := r.Time
				if len(day) >= 10 {
					day = day[:10]
				}
				if days[day] == nil {
					days[day] = &DayUsage{Day: day}
				}
				days[day].In += r.In
				days[day].Out += r.Out
			}
			f.Close()
		}
		if evs, err := s.Log.Read(); err == nil {
			for _, ev := range evs {
				switch ev.Type {
				case osint.EvToolCall:
					rep.Network.ToolCalls++
				case osint.EvGuardrailBlocked:
					rep.Network.Blocked++
				case osint.EvEvidenceCaptured:
					var r osint.EvidenceRecord
					if json.Unmarshal(ev.Data, &r) == nil {
						rep.Network.Artifacts++
						rep.Network.Bytes += int64(r.Size)
						rep.Network.ByKind[r.Kind]++
					}
				}
			}
		}
	}
	for _, d := range days {
		rep.ByDay = append(rep.ByDay, *d)
	}
	sort.Slice(rep.ByDay, func(i, j int) bool { return rep.ByDay[i].Day < rep.ByDay[j].Day })
	sort.Slice(all, func(i, j int) bool { return all[i].Time > all[j].Time })
	if len(all) > 100 {
		all = all[:100]
	}
	rep.Recent = all
	return rep
}
