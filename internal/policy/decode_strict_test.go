package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v0.15.0 fix (fix-policy-unknown-key-fail-open): Parse used yaml.Unmarshal,
// which silently ignores keys the Policy/Rule/Match structs do not know. Every
// zero value it falls back to means a WIDER rule, so one misspelled key widened
// the rule the operator meant to tighten: `scop:` dropped the write confinement
// (an in-scope symlink to /etc became an allowed write to /etc/passwd), and a
// misspelled `match:` dropped the predicate entirely (allow any exec). Parse now
// decodes with KnownFields(true), so the typo is a loud parse error.
func TestParseRejectsUnknownKeys(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantKey string
	}{
		{
			name: "misspelled scope on an fs_write allow rule",
			src: `
default: deny
rules:
  - match: {action: fs_write, target_glob: "$PWD/**"}
    decision: allow
    scop: "$PWD"
`,
			wantKey: "scop",
		},
		{
			name: "misspelled match drops the whole predicate",
			src: `
default: deny
rules:
  - mate: {action: exec, target_glob: "npm install*"}
    decision: allow
`,
			wantKey: "mate",
		},
		{
			name: "misspelled target_glob makes the rule match any target",
			src: `
default: ask
rules:
  - match: {action: net_egress, targt_glob: "evil.example"}
    decision: deny
`,
			wantKey: "targt_glob",
		},
		{
			name: "unknown key at the policy root",
			src: `
defualt: deny
rules: []
`,
			wantKey: "defualt",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]byte(tc.src))
			if err == nil {
				t.Fatalf("a misspelled policy key must fail to parse, got a policy with %d rule(s): %+v", len(p.Rules), p.Rules)
			}
			if !strings.Contains(err.Error(), tc.wantKey) {
				t.Fatalf("parse error should name the offending key %q, got: %v", tc.wantKey, err)
			}
		})
	}
}

// TestShippedPoliciesStillParseStrict guards the other direction: strict
// decoding must not reject a well-formed policy. Every policy file the repo
// ships, plus an empty file (the pre-`init` case, which decodes as io.EOF), must
// still load.
func TestShippedPoliciesStillParseStrict(t *testing.T) {
	for _, rel := range []string{
		filepath.Join("cmd", "agentgate", "policy.default.yaml"),
		filepath.Join("examples", "policies", "supply-chain.yaml"),
		filepath.Join("docs", "demo.policy.yaml"),
	} {
		path := findRepoFileStrict(t, rel)
		if path == "" {
			t.Skipf("%s not found by walking up from the test dir — the strict-decode guard needs the repo layout", rel)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if _, err := Parse(data); err != nil {
			t.Fatalf("shipped policy %s must still parse under strict decoding: %v", rel, err)
		}
	}

	// An empty policy file is not an unknown-key error.
	p, err := Parse(nil)
	if err != nil {
		t.Fatalf("an empty policy file must parse as an empty policy, got: %v", err)
	}
	if len(p.Rules) != 0 || p.Default != Ask {
		t.Fatalf("empty policy should have no rules and default ask, got %d rule(s) default=%q", len(p.Rules), p.Default)
	}
}

// v0.15.0 fix (fix-policy-decision-error-index): the invalid-decision error
// formatted the 0-based loop variable while the sibling invalid-action error
// used i+1, so the first bad rule was reported as "rule 0" — an index that
// exists in no table the tool prints (`agentgate policy`, `policy rm`).
func TestInvalidDecisionErrorNamesOneBasedRule(t *testing.T) {
	firstBad := `
default: ask
rules:
  - match: {action: exec, target_glob: "*"}
    decision: alow
`
	if _, err := Parse([]byte(firstBad)); err == nil {
		t.Fatal("an invalid decision must be rejected")
	} else if !strings.Contains(err.Error(), "rule 1:") {
		t.Fatalf("the first rule is rule #1 in every table the tool prints; error said: %v", err)
	} else if strings.Contains(err.Error(), "rule 0:") {
		t.Fatalf("error still reports the 0-based index: %v", err)
	}

	thirdBad := `
default: ask
rules:
  - match: {action: exec, target_glob: "a"}
    decision: allow
  - match: {action: exec, target_glob: "b"}
    decision: deny
  - match: {action: exec, target_glob: "c"}
    decision: nope
`
	if _, err := Parse([]byte(thirdBad)); err == nil {
		t.Fatal("an invalid decision must be rejected")
	} else if !strings.Contains(err.Error(), "rule 3:") {
		t.Fatalf("the third rule is rule #3; error said: %v", err)
	}
}

// findRepoFileStrict walks up from the test working directory until it finds rel.
// It mirrors the helpers the cmd tests use (go test runs in the package dir).
func findRepoFileStrict(t *testing.T, rel string) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 8; i++ {
		cand := filepath.Join(dir, rel)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}
