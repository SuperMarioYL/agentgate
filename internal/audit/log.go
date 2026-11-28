// Package audit writes an append-only JSONL trail of every gated decision.
//
// One line per action keeps the log greppable and replayable. The log is the
// post-hoc answer to "what did the agent touch, and what did I allow?".
package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	agentctx "github.com/SuperMarioYL/agentgate/internal/context"
	"github.com/SuperMarioYL/agentgate/internal/policy"
)

// Entry is one line in the audit log.
type Entry struct {
	Time     time.Time           `json:"time"`
	Action   agentctx.ActionKind `json:"action"`
	Target   string              `json:"target"`
	Intent   string              `json:"intent"`
	Agent    string              `json:"agent"`
	Decision policy.Decision     `json:"decision"`
	// Source records how the decision was reached, so the trail can distinguish a
	// human choice from an automatic one:
	//   rule        — a policy rule matched and decided (allow or deny)
	//   default     — no rule matched, so the policy default decided
	//   scope       — a matched fs_write allow rule's scope rejected the path
	//   operator    — the operator answered the prompt (allow or deny)
	//   no-operator — nobody was attached to answer (stdin EOF/closed), so the
	//                 fail-closed default denied it
	//   always      — the operator chose [A]lways and the allow rule was persisted
	//   enforce     — headless `--enforce`: no prompt, an `ask` resolved to deny
	Source string `json:"source"`
}

// Logger appends entries to a JSONL file. Safe for concurrent use.
type Logger struct {
	mu sync.Mutex
	w  io.Writer
	c  io.Closer
}

// Open opens (creating parent dirs as needed) the audit log for appending.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Logger{w: f, c: f}, nil
}

// NewWriter wraps an arbitrary writer (used in tests).
func NewWriter(w io.Writer) *Logger { return &Logger{w: w} }

// Record writes one entry as a single JSON line.
func (l *Logger) Record(e Entry) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.w.Write(append(b, '\n')); err != nil {
		return err
	}
	return nil
}

// Close releases the underlying file, if any.
func (l *Logger) Close() error {
	if l.c != nil {
		return l.c.Close()
	}
	return nil
}

// Read parses every entry from a JSONL audit log. A single malformed or
// truncated line (the common SIGKILLed-agent torn trailing entry, or a crash
// mid-Record's single Write) is SKIPPED, not fatal: the valid entries before
// and after it are still returned with a nil error, so `agentgate audit` stays
// readable without hand-editing the file.
//
// This replaces an earlier json.NewDecoder + `for dec.More()` loop that called
// Decode per entry and returned on the FIRST line that failed to decode — a
// single torn tail discarded even the valid entries decoded before the bad line
// (auditCmd treats any non-IsNotExist error as fatal, so the whole audit
// feature was unreadable until the file was hand-edited). A torn tail no longer
// aborts the read, so auditCmd needs no change.
//
// Lines are read without a length cap: a long-but-valid entry (a large intent or
// target string) is data, not a parse failure, and must not end the traversal.
func Read(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var entries []Entry
	// Read with a bufio.Reader rather than a bufio.Scanner: Scanner enforces a
	// maximum token size (1 MiB here), and an oversized line made Scan stop with
	// bufio.ErrTooLong, which ended the loop silently — the oversized entry AND
	// every entry after it were dropped while Read still returned a nil error, so
	// `agentgate audit` printed a partial trail and exited 0. ReadString has no
	// line-length cap, so no line is unscannable and the trail stays complete.
	// The intent string is supplied by the agent/operator, so a large value is
	// reachable in practice.
	r := bufio.NewReader(f)
	for {
		line, readErr := r.ReadString('\n')
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			var e Entry
			if err := json.Unmarshal([]byte(trimmed), &e); err == nil {
				entries = append(entries, e)
			}
			// A malformed/truncated line is skipped and the rest still returned —
			// a torn tail must not make the whole audit feature unreadable.
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			// A genuine read error is NOT a clean end of file: return what was
			// read together with the error so the caller cannot present a
			// silently truncated trail as complete.
			return entries, readErr
		}
	}
	return entries, nil
}
