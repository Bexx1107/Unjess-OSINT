// Package osint implements the Unjess OSINT harness core: a hash-chained
// chain-of-custody log, a content-addressed evidence store, network and
// workflow guardrails, claim validation, verification, sealing and reporting.
//
// Design notes:
//   - The custody log is the single source of truth. Case state is derived by
//     replaying it, so nothing outside the log can silently change a case.
//   - A valid hash chain detects modification relative to a trusted anchor
//     (for example a head hash printed in a signed report). It does not
//     authenticate an actor merely because a name appears in an event.
//   - A valid file hash establishes byte integrity only, not the truth of a
//     source or the identity of its author.
package osint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// GenesisHash is the "previous hash" of the first entry in every log.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// maxEventData bounds the size of a single event payload.
const maxEventData = 256 * 1024

// Event is one entry in the custody log.
type Event struct {
	Seq   uint64          `json:"seq"`
	Time  string          `json:"time"`
	Type  string          `json:"type"`
	Actor string          `json:"actor"`
	Data  json.RawMessage `json:"data"`
	Prev  string          `json:"prev"`
	Hash  string          `json:"hash"`
}

type eventHashInput struct {
	Seq   uint64          `json:"seq"`
	Time  string          `json:"time"`
	Type  string          `json:"type"`
	Actor string          `json:"actor"`
	Data  json.RawMessage `json:"data"`
	Prev  string          `json:"prev"`
}

// ComputeHash returns the SHA-256 of the event's canonical form.
func (e Event) ComputeHash() string {
	in := eventHashInput{Seq: e.Seq, Time: e.Time, Type: e.Type, Actor: e.Actor, Data: e.Data, Prev: e.Prev}
	b, _ := json.Marshal(in)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var logLocks sync.Map // absolute path -> *sync.Mutex

func lockFor(path string) *sync.Mutex {
	m, _ := logLocks.LoadOrStore(path, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// Log is an append-only, hash-chained JSONL file.
type Log struct {
	path string
}

// OpenLog returns a handle for the log at path. The file is created lazily.
func OpenLog(path string) *Log {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return &Log{path: abs}
}

// Path returns the absolute log path.
func (l *Log) Path() string { return l.path }

// Append adds an event and returns it. data is marshalled to JSON.
func (l *Log) Append(eventType, actor string, data any) (Event, error) {
	if strings.TrimSpace(eventType) == "" {
		return Event{}, errors.New("custody: event type is required")
	}
	if strings.TrimSpace(actor) == "" {
		return Event{}, errors.New("custody: actor is required")
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return Event{}, fmt.Errorf("custody: cannot encode event data: %w", err)
	}
	if string(raw) == "null" {
		raw = []byte("{}")
	}
	if len(raw) > maxEventData {
		return Event{}, fmt.Errorf("custody: event data too large (%d bytes)", len(raw))
	}
	mu := lockFor(l.path)
	mu.Lock()
	defer mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return Event{}, err
	}
	last, err := l.lastLocked()
	if err != nil {
		return Event{}, err
	}
	ev := Event{
		Seq:   last.Seq + 1,
		Time:  time.Now().UTC().Format(time.RFC3339Nano),
		Type:  eventType,
		Actor: actor,
		Data:  json.RawMessage(raw),
		Prev:  GenesisHash,
	}
	if last.Seq > 0 {
		ev.Prev = last.Hash
	}
	ev.Hash = ev.ComputeHash()
	line, err := json.Marshal(ev)
	if err != nil {
		return Event{}, err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return Event{}, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return Event{}, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return Event{}, err
	}
	if err := f.Close(); err != nil {
		return Event{}, err
	}
	return ev, nil
}

// lastLocked reads the final event. Caller must hold the path lock.
func (l *Log) lastLocked() (Event, error) {
	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return Event{}, nil
		}
		return Event{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Event{}, err
	}
	if st.Size() == 0 {
		return Event{}, nil
	}
	window := int64(maxEventData + 4096)
	for {
		start := st.Size() - window
		if start < 0 {
			start = 0
		}
		buf := make([]byte, st.Size()-start)
		if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
			return Event{}, err
		}
		trimmed := bytes.TrimRight(buf, "\r\n")
		idx := bytes.LastIndexByte(trimmed, '\n')
		if idx < 0 && start > 0 {
			window *= 2
			continue
		}
		line := trimmed[idx+1:]
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return Event{}, fmt.Errorf("custody: last log line is corrupt: %w", err)
		}
		return ev, nil
	}
}

// Read returns every event in order. Corrupt lines abort with an error.
func (l *Log) Read() ([]Event, error) {
	mu := lockFor(l.path)
	mu.Lock()
	defer mu.Unlock()
	data, err := os.ReadFile(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Event
	for i, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return out, fmt.Errorf("custody: line %d is corrupt: %w", i+1, err)
		}
		out = append(out, ev)
	}
	return out, nil
}

// ChainReport is the result of verifying the hash chain.
type ChainReport struct {
	OK      bool   `json:"ok"`
	Entries int    `json:"entries"`
	Head    string `json:"head"`
	// BrokenAt is the 1-based sequence number of the first bad entry (0 if OK).
	BrokenAt uint64 `json:"broken_at,omitempty"`
	Error    string `json:"error,omitempty"`
}

// VerifyChain recomputes every hash and link. anchor, if non-empty, must equal
// the hash of the entry at anchorSeq (a previously recorded trusted head).
func (l *Log) VerifyChain(anchorSeq uint64, anchor string) ChainReport {
	events, err := l.Read()
	rep := ChainReport{Entries: len(events), Head: GenesisHash}
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	prev := GenesisHash
	for i, ev := range events {
		want := uint64(i + 1)
		if ev.Seq != want {
			rep.BrokenAt, rep.Error = want, fmt.Sprintf("sequence gap: expected %d, found %d", want, ev.Seq)
			return rep
		}
		if ev.Prev != prev {
			rep.BrokenAt, rep.Error = want, "previous-hash link does not match"
			return rep
		}
		if got := ev.ComputeHash(); got != ev.Hash {
			rep.BrokenAt, rep.Error = want, "entry hash does not match its contents"
			return rep
		}
		if anchor != "" && ev.Seq == anchorSeq && ev.Hash != anchor {
			rep.BrokenAt, rep.Error = want, "entry does not match the trusted anchor"
			return rep
		}
		prev = ev.Hash
	}
	if anchor != "" && anchorSeq > uint64(len(events)) {
		rep.Error = "log is shorter than the trusted anchor (entries were removed)"
		rep.BrokenAt = uint64(len(events)) + 1
		return rep
	}
	rep.Head = prev
	rep.OK = true
	return rep
}

// HashBytes returns the lowercase hex SHA-256 of b.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// HashFile returns the lowercase hex SHA-256 of a file.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
