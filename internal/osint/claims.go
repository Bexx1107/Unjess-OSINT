package osint

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ExtractLocator returns the text found at locator inside data.
//
//	json:/a/b/0   RFC 6901 pointer into a JSON document
//	lines:a-b     1-based inclusive line span of a text document
//	bytes:a-b     half-open byte range
func ExtractLocator(data []byte, locator string) (string, error) {
	kind, spec, ok := strings.Cut(strings.TrimSpace(locator), ":")
	if !ok {
		return "", fmt.Errorf("locator %q must look like json:/ptr, lines:a-b or bytes:a-b", locator)
	}
	switch kind {
	case "json":
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			return "", fmt.Errorf("evidence is not valid JSON: %w", err)
		}
		return resolvePointer(doc, spec)
	case "lines":
		a, b, err := parseRange(spec)
		if err != nil {
			return "", err
		}
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		lines := strings.Split(text, "\n")
		if a < 1 || b < a || b > len(lines) {
			return "", fmt.Errorf("line range %d-%d is outside the document (%d lines)", a, b, len(lines))
		}
		return strings.Join(lines[a-1:b], "\n"), nil
	case "bytes":
		a, b, err := parseRange(spec)
		if err != nil {
			return "", err
		}
		if a < 0 || b <= a || b > len(data) {
			return "", fmt.Errorf("byte range %d-%d is outside the artifact (%d bytes)", a, b, len(data))
		}
		return string(data[a:b]), nil
	}
	return "", fmt.Errorf("unknown locator kind %q", kind)
}

func parseRange(spec string) (int, int, error) {
	l, r, ok := strings.Cut(spec, "-")
	if !ok {
		n, err := strconv.Atoi(spec)
		if err != nil {
			return 0, 0, fmt.Errorf("bad range %q", spec)
		}
		return n, n, nil
	}
	a, err1 := strconv.Atoi(l)
	b, err2 := strconv.Atoi(r)
	if err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("bad range %q", spec)
	}
	return a, b, nil
}

func resolvePointer(doc any, ptr string) (string, error) {
	cur := doc
	if ptr != "" {
		if !strings.HasPrefix(ptr, "/") {
			return "", fmt.Errorf("JSON pointer %q must start with /", ptr)
		}
		for _, raw := range strings.Split(ptr[1:], "/") {
			tok := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
			switch v := cur.(type) {
			case map[string]any:
				next, ok := v[tok]
				if !ok {
					return "", fmt.Errorf("JSON pointer %q: key %q not found", ptr, tok)
				}
				cur = next
			case []any:
				i, err := strconv.Atoi(tok)
				if err != nil || i < 0 || i >= len(v) {
					return "", fmt.Errorf("JSON pointer %q: bad array index %q", ptr, tok)
				}
				cur = v[i]
			default:
				return "", fmt.Errorf("JSON pointer %q: cannot descend into a scalar at %q", ptr, tok)
			}
		}
	}
	if s, ok := cur.(string); ok {
		return s, nil
	}
	b, _ := json.Marshal(cur)
	return string(b), nil
}

func normalizeText(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

// CheckSource re-reads the cited artifact, verifies its hash and confirms the
// quoted value really appears at the cited location. Citations that merely
// exist are not enough.
func (s *Store) CheckSource(src Source, st *State) error {
	if _, ok := st.FindEvidence(src.Evidence); !ok {
		return fmt.Errorf("evidence %q is not part of this case", src.Evidence)
	}
	if strings.TrimSpace(src.Locator) == "" {
		return fmt.Errorf("a precise locator is required for evidence %s", short(src.Evidence))
	}
	if strings.TrimSpace(src.Value) == "" {
		return fmt.Errorf("the quoted value is required for evidence %s", short(src.Evidence))
	}
	data, err := s.ReadEvidence(src.Evidence)
	if err != nil {
		return err
	}
	found, err := ExtractLocator(data, src.Locator)
	if err != nil {
		return err
	}
	if !strings.Contains(normalizeText(found), normalizeText(src.Value)) {
		return fmt.Errorf("the quoted value does not appear at %s in evidence %s", src.Locator, short(src.Evidence))
	}
	return nil
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// AddClaim records a typed finding after checking its support.
//
//	supported     at least one source, every source re-verified, plus a derivation
//	contradicted  at least one source re-verified; states what conflicts
//	possible      sources are checked when present; the claim stays labelled as a lead
//	gap           no sources; a reason says what could not be established
func (s *Store) AddClaim(actor string, c Claim) (Claim, error) {
	defer s.lock()()
	if err := agent(actor); err != nil {
		return c, err
	}
	st, err := s.Load()
	if err != nil {
		return c, err
	}
	if st.Phase != PhaseCollect && st.Phase != PhaseChallenge {
		return c, s.blocked(actor, "phase", "findings are recorded during collect or challenge (current phase: "+string(st.Phase)+")")
	}
	c.Text = strings.TrimSpace(c.Text)
	if c.Text == "" {
		return c, &Blocked{"claim_text", "a claim needs text"}
	}
	switch c.Status {
	case StatusSupported, StatusContradicted:
		if len(c.Sources) == 0 {
			return c, s.blocked(actor, "evidence_before_conclusions", fmt.Sprintf("a %s finding needs at least one cited source", c.Status))
		}
		if c.Status == StatusSupported && strings.TrimSpace(c.Derivation) == "" {
			return c, &Blocked{"claim_derivation", "state how the text follows from the quoted values"}
		}
	case StatusPossible:
	case StatusGap:
		if strings.TrimSpace(c.Reason) == "" {
			return c, &Blocked{"gap_reason", "a gap needs a reason (what could not be established and why)"}
		}
		if len(c.Sources) > 0 {
			return c, &Blocked{"gap_sources", "a gap has no sources; record what was missing in the reason"}
		}
	default:
		return c, &Blocked{"claim_status", "status must be supported, possible, contradicted or gap"}
	}
	for _, src := range c.Sources {
		if err := s.CheckSource(src, st); err != nil {
			return c, s.blocked(actor, "citation_check", err.Error())
		}
	}
	if c.Supersedes != "" {
		ok := false
		for _, o := range st.Claims {
			if o.ID == c.Supersedes && !o.Superseded {
				ok = true
			}
		}
		if !ok {
			return c, &Blocked{"supersedes", "claim " + c.Supersedes + " does not exist or is already superseded"}
		}
	}
	c.ID = fmt.Sprintf("C-%03d", len(st.Claims)+1)
	if _, err := s.Log.Append(EvClaimAdded, actor, c); err != nil {
		return c, err
	}
	return c, nil
}
