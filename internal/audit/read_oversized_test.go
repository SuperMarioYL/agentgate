package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuperMarioYL/agentgate/internal/policy"
)

// v0.15.0 fix (fix-audit-oversized-line-truncation): Read scanned with a
// bufio.Scanner capped at 1 MiB. A longer-but-valid line made Scan stop with
// bufio.ErrTooLong, which ended the loop silently — that entry AND every entry
// after it were dropped while Read returned a nil error, so `agentgate audit`
// printed a partial trail and exited 0. The intent/target strings are supplied
// by the agent, so a large value is reachable.
func TestReadKeepsEntriesAroundOversizedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	bigTarget := strings.Repeat("x", 1_100_000) // above the old 1 MiB scanner cap
	lines := []string{
		`{"time":"2026-11-28T00:00:01Z","action":"exec","target":"first-allowed","decision":"allow","source":"rule"}`,
		`{"time":"2026-11-28T00:00:02Z","action":"exec","target":"` + bigTarget + `","decision":"allow","source":"operator"}`,
		`{"time":"2026-11-28T00:00:03Z","action":"net_egress","target":"last-denied:443","decision":"deny","source":"rule"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	entries, err := Read(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("a long-but-valid line must not truncate the trail: want 3 entries, got %d", len(entries))
	}
	if entries[0].Target != "first-allowed" {
		t.Fatalf("first entry wrong: %q", entries[0].Target)
	}
	if len(entries[1].Target) != len(bigTarget) {
		t.Fatalf("oversized entry was not read back intact: got %d bytes, want %d", len(entries[1].Target), len(bigTarget))
	}
	// The entry AFTER the oversized one is the one the scanner used to drop.
	if entries[2].Target != "last-denied:443" || entries[2].Decision != policy.Deny {
		t.Fatalf("entry after the oversized line is missing or wrong: %+v", entries[2])
	}
}

// TestReadStillSkipsMalformedLine re-asserts the v0.9.0 torn-tail guarantee on
// the new reader: a genuinely unparseable line is skipped, and valid entries on
// both sides are still returned with a nil error.
func TestReadStillSkipsMalformedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	content := `{"action":"exec","target":"before","decision":"allow","source":"rule"}` + "\n" +
		`{"action":"exec","target":"torn` + "\n" +
		`{"action":"exec","target":"after","decision":"deny","source":"rule"}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := Read(path)
	if err != nil {
		t.Fatalf("a malformed line must not make Read fail: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("want 2 valid entries around the malformed line, got %d: %+v", len(entries), entries)
	}
	if entries[0].Target != "before" || entries[1].Target != "after" {
		t.Fatalf("entries around the malformed line wrong: %+v", entries)
	}
}
