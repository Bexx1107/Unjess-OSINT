package osint

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// targetIdent reduces a plan target (URL, host, identifier) to the identifier
// that scope applies to. Free-text targets yield "".
func targetIdent(t string) string {
	t = strings.TrimSpace(t)
	if t == "" || strings.Contains(t, " ") {
		return ""
	}
	if u, err := url.Parse(t); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return t
}

// Identifier is a selector that belongs to a target workspace.
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Note  string `json:"note,omitempty"`
}

// Workspace groups everything known about one target: identifiers, notes and
// any number of cases.
type Workspace struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Kind        string       `json:"kind"` // person | organisation | domain | infrastructure | other
	Description string       `json:"description"`
	Identifiers []Identifier `json:"identifiers"`
	Created     string       `json:"created"`
	Updated     string       `json:"updated"`
	Archived    bool         `json:"archived"`
}

var wsMu sync.Mutex

func wsDir(home, id string) string { return filepath.Join(Root(home), "workspaces", id) }

// ValidWSID reports whether id is a well-formed workspace id.
func ValidWSID(id string) bool {
	if !strings.HasPrefix(id, "WS-") || len(id) > 40 {
		return false
	}
	for _, r := range id[3:] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-') {
			return false
		}
	}
	return true
}

// WorkspaceLog is the hash-chained activity log of a workspace.
func WorkspaceLog(home, id string) *Log {
	return OpenLog(filepath.Join(wsDir(home, id), "activity.jsonl"))
}

func cleanIdentifiers(in []Identifier) []Identifier {
	seen := map[string]bool{}
	var out []Identifier
	for _, i := range in {
		i.Value = strings.TrimSpace(i.Value)
		if i.Value == "" {
			continue
		}
		if i.Type == "" || i.Type == "auto" {
			i.Type = IdentType(i.Value)
		}
		k := strings.ToLower(i.Value)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, i)
	}
	return out
}

// CreateWorkspace creates a target workspace.
func CreateWorkspace(home string, w Workspace, actor string) (*Workspace, error) {
	w.Name = strings.TrimSpace(w.Name)
	if w.Name == "" {
		return nil, &Blocked{"workspace_name", "a target workspace needs a name"}
	}
	if w.Kind == "" {
		w.Kind = "other"
	}
	n := newID()
	w.ID = "WS-" + time.Now().UTC().Format("20060102") + "-" + n[len(n)-6:]
	w.Identifiers = cleanIdentifiers(w.Identifiers)
	w.Created = time.Now().UTC().Format(time.RFC3339)
	w.Updated = w.Created
	if err := saveWorkspace(home, &w); err != nil {
		return nil, err
	}
	_, _ = WorkspaceLog(home, w.ID).Append("workspace_created", actor, map[string]any{"name": w.Name, "kind": w.Kind, "identifiers": w.Identifiers})
	return &w, nil
}

func saveWorkspace(home string, w *Workspace) error {
	wsMu.Lock()
	defer wsMu.Unlock()
	dir := wsDir(home, w.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(w, "", "  ")
	tmp := filepath.Join(dir, "workspace.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "workspace.json"))
}

// LoadWorkspace reads a workspace.
func LoadWorkspace(home, id string) (*Workspace, error) {
	if !ValidWSID(id) {
		return nil, fmt.Errorf("invalid workspace id %q", id)
	}
	b, err := os.ReadFile(filepath.Join(wsDir(home, id), "workspace.json"))
	if err != nil {
		return nil, fmt.Errorf("workspace %s not found", id)
	}
	var w Workspace
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// UpdateWorkspace changes name, kind, description, identifiers or archived
// state. Every change is written to the workspace activity log.
func UpdateWorkspace(home string, w Workspace, actor string) (*Workspace, error) {
	cur, err := LoadWorkspace(home, w.ID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(w.Name) == "" {
		return nil, &Blocked{"workspace_name", "a target workspace needs a name"}
	}
	cur.Name, cur.Kind, cur.Description, cur.Archived = strings.TrimSpace(w.Name), w.Kind, w.Description, w.Archived
	cur.Identifiers = cleanIdentifiers(w.Identifiers)
	cur.Updated = time.Now().UTC().Format(time.RFC3339)
	if err := saveWorkspace(home, cur); err != nil {
		return nil, err
	}
	_, _ = WorkspaceLog(home, cur.ID).Append("workspace_updated", actor, map[string]any{"name": cur.Name, "kind": cur.Kind, "archived": cur.Archived, "identifiers": cur.Identifiers})
	return cur, nil
}

// ListWorkspaces returns every workspace, most recently updated first.
func ListWorkspaces(home string) []Workspace {
	entries, _ := os.ReadDir(filepath.Join(Root(home), "workspaces"))
	var out []Workspace
	for _, e := range entries {
		if !e.IsDir() || !ValidWSID(e.Name()) {
			continue
		}
		if w, err := LoadWorkspace(home, e.Name()); err == nil {
			out = append(out, *w)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Updated > out[j].Updated })
	return out
}

// Notes returns the workspace notes (markdown).
func Notes(home, id string) string {
	b, _ := os.ReadFile(filepath.Join(wsDir(home, id), "notes.md"))
	return string(b)
}

// SaveNotes stores workspace notes and logs their hash.
func SaveNotes(home, id, text, actor string) error {
	if !ValidWSID(id) {
		return errors.New("invalid workspace id")
	}
	if len(text) > 1<<20 {
		return errors.New("notes are too large")
	}
	if err := os.WriteFile(filepath.Join(wsDir(home, id), "notes.md"), []byte(text), 0o644); err != nil {
		return err
	}
	_, err := WorkspaceLog(home, id).Append("notes_saved", actor, map[string]any{"sha256": HashBytes([]byte(text)), "bytes": len(text)})
	return err
}

// CasesIn returns the ids of cases that belong to a workspace.
func CasesIn(home, wsID string) []string {
	var out []string
	for _, id := range ListCases(home) {
		s, err := OpenStore(home, id)
		if err != nil {
			continue
		}
		evs, err := s.Log.Read()
		if err != nil || len(evs) == 0 {
			continue
		}
		var d caseOpenedData
		if json.Unmarshal(evs[0].Data, &d) == nil && d.Workspace == wsID {
			out = append(out, id)
		}
	}
	return out
}
