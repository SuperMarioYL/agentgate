// Package policy loads, parses, and evaluates the AgentGate policy DSL.
//
// A policy is an ordered list of rules; the first rule whose match clause
// matches a GateRequest wins (first-match-wins). Each rule resolves to one of
// three decisions: allow, deny, or ask (prompt the operator at runtime).
package policy

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	agentctx "github.com/SuperMarioYL/agentgate/internal/context"
	"gopkg.in/yaml.v3"
)

// Decision is the resolution of a GateRequest against a Policy.
type Decision string

const (
	// Allow lets the action proceed without prompting.
	Allow Decision = "allow"
	// Deny blocks the action without prompting.
	Deny Decision = "deny"
	// Ask defers to the operator via the interactive prompt.
	Ask Decision = "ask"
)

// Match is the predicate half of a Rule.
type Match struct {
	// Action restricts the rule to one action kind; empty matches any.
	Action agentctx.ActionKind `yaml:"action,omitempty"`
	// TargetGlob is a glob matched against the request's Target; empty matches any.
	TargetGlob string `yaml:"target_glob,omitempty"`
}

// Rule pairs a Match with a Decision. Scope, when set on an fs_write allow rule,
// confines writes to that path prefix.
type Rule struct {
	Match    Match    `yaml:"match"`
	Decision Decision `yaml:"decision"`
	Scope    string   `yaml:"scope,omitempty"`
}

// Policy is an ordered set of rules plus a default applied when none match.
type Policy struct {
	// Rules are evaluated top-to-bottom; first match wins.
	Rules []Rule `yaml:"rules"`
	// Default is used when no rule matches. Defaults to Ask if unset.
	Default Decision `yaml:"default,omitempty"`

	path string
}

// Resolution is the outcome of evaluating a request, including which rule fired
// and where it sits in the rule list. RuleIndex is the matched rule's position
// in p.Rules (0-based); it is -1 when the decision came from the default (no
// rule matched). The gate's --always path uses RuleIndex to insert a persisted
// allow rule immediately before the ask rule that prompted, instead of at the
// front of the whole list.
type Resolution struct {
	Decision    Decision
	Rule        *Rule
	RuleIndex   int
	FromDefault bool
}

// Load reads and parses a policy file from disk.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", path, err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}
	p.path = path
	return p, nil
}

// Parse builds a Policy from raw YAML.
//
// Decoding is STRICT: an unknown key is a parse error, not a silently dropped
// field. yaml.Unmarshal ignores keys the structs do not know, and every zero
// value it falls back to means a WIDER rule — a misspelled `scope:` removes the
// write confinement, a misspelled `target_glob:` matches every target, and a
// misspelled `match:` drops the predicate entirely (allow any exec). An operator
// typo therefore used to widen the very rule they meant to tighten, with no
// warning. KnownFields makes the typo loud at parse time instead.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	// An empty policy file decodes as io.EOF (no document), which is not an
	// error: it is the same empty policy yaml.Unmarshal produced before.
	if err := dec.Decode(&p); err != nil && err != io.EOF {
		return nil, err
	}
	if p.Default == "" {
		p.Default = Ask
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) validate() error {
	for i, r := range p.Rules {
		// An unknown action kind is a rule that can never fire: Rule.matches
		// compares Action for equality against the request's ActionKind, so a
		// typo like `net_egres` silently never matches while the rule still
		// renders in `agentgate policy` as an active row. Reject it here so
		// Parse/Load fail loudly instead of shipping a dead rule that an
		// operator believes is enforcing.
		switch r.Match.Action {
		case "", agentctx.ActionExec, agentctx.ActionFSWrite, agentctx.ActionNetEgress:
		default:
			return fmt.Errorf("rule %d: invalid action %q (want exec|fs_write|net_egress, or empty to match any action)",
				i+1, r.Match.Action)
		}
		switch r.Decision {
		case Allow, Deny, Ask:
		default:
			return fmt.Errorf("rule %d: invalid decision %q (want allow|deny|ask)", i+1, r.Decision)
		}
	}
	switch p.Default {
	case Allow, Deny, Ask:
	default:
		return fmt.Errorf("invalid default decision %q", p.Default)
	}
	return nil
}

// Path returns the file the policy was loaded from (empty if parsed in-memory).
func (p *Policy) Path() string { return p.path }

// Resolve evaluates a request against the policy using first-match-wins.
func (p *Policy) Resolve(req agentctx.GateRequest) Resolution {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.matches(req) {
			return Resolution{Decision: r.Decision, Rule: r, RuleIndex: i}
		}
	}
	return Resolution{Decision: p.Default, RuleIndex: -1, FromDefault: true}
}

func (r *Rule) matches(req agentctx.GateRequest) bool {
	if r.Match.Action != "" && r.Match.Action != req.Action {
		return false
	}
	if r.Match.TargetGlob == "" {
		return true
	}
	// Expand env vars in the glob the same way scope.go expands a Scope, so the
	// shipped `$PWD/**` allow rule actually resolves to the working directory
	// instead of being matched literally (and matching nothing). Without this,
	// the fs_write allow rule in policy.default.yaml / policy.yaml.example was a
	// dead letter: a literal `$PWD/**` never has the real cwd as a prefix.
	pattern, target := os.ExpandEnv(r.Match.TargetGlob), req.Target
	if req.Action == agentctx.ActionNetEgress {
		// Host names are case-insensitive (RFC 4343): a resolver and Go's dialer
		// treat TELEMETRY.EVIL.EXAMPLE and telemetry.evil.example as the same
		// name, so matching the policy host case-sensitively let any casing of a
		// denied host slip past the deny rule (and an uppercase spelling of an
		// allowed host fall through to the default). The live proxy forwards the
		// client's host string verbatim (internal/gate/net.go), so that casing is
		// attacker-controlled. Fold both sides for net egress only: exec command
		// lines and fs_write paths keep case-sensitive globs.
		pattern, target = strings.ToLower(pattern), strings.ToLower(target)
	}
	return globMatch(pattern, target)
}

// globMatch matches a glob pattern against a target. It supports a trailing or
// embedded "**" as a multi-segment wildcard in addition to filepath.Match's
// single-segment "*", which makes path-scope and host patterns ergonomic.
func globMatch(pattern, target string) bool {
	if pattern == "*" || pattern == "**" {
		return true
	}
	if strings.Contains(pattern, "**") {
		parts := strings.SplitN(pattern, "**", 2)
		prefix, suffix := parts[0], parts[1]
		if !strings.HasPrefix(target, prefix) {
			return false
		}
		// A non-empty suffix must anchor to the END of the target, not appear
		// anywhere inside it. A bare Contains here over-matches path globs: a
		// scope like `/proj/**.env` would otherwise match
		// `/proj/.env.backup/passwd`, widening allow/scope rules past intent —
		// the same over-match class the host-token boundary fix closed for net
		// egress, here for path/`**` globs.
		return suffix == "" || strings.HasSuffix(target, suffix)
	}
	if ok, _ := filepath.Match(pattern, target); ok {
		return true
	}
	// A bare token (e.g. a host name) matches the whole target or the host part
	// of a `host:port` target, so `registry.npmjs.org` matches
	// `registry.npmjs.org:443`. It must NOT match on a bare substring: a rule for
	// `github.com` must not allow egress to `github.com.evil.com` (suffix attack),
	// `notgithub.com` (prefix attack), or `evilgithub.com` — that would defeat the
	// egress allowlist entirely.
	if !strings.ContainsAny(pattern, "*?[") {
		return hostTokenMatch(pattern, target)
	}
	// For command lines (which contain '/' that filepath.Match treats as a hard
	// segment boundary) fall back to a wildcard matcher where '*' spans any
	// characters, so "*npm install*" and "*curl*" match an argv string.
	if strings.Contains(pattern, "*") {
		return starMatch(pattern, target)
	}
	return false
}

// hostTokenMatch matches a bare (wildcard-free) token against a target on a
// host boundary. It accepts an exact match, a `token:port` target (the common
// egress case), and `*.`-rooted subdomain matching when the token begins with a
// leading dot (".github.com" matches "api.github.com:443" but not "github.com").
// Everything else — substrings, prefix/suffix splices — is rejected.
func hostTokenMatch(token, target string) bool {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	if strings.HasPrefix(token, ".") {
		return strings.HasSuffix(host, token)
	}
	return host == token
}

// starMatch matches a pattern containing '*' wildcards against target, treating
// each '*' as ".*" (any run of characters, slashes included). '?'/'[' classes
// are not interpreted here; this is a pragmatic command-line matcher.
func starMatch(pattern, target string) bool {
	parts := strings.Split(pattern, "*")
	pos := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(target[pos:], part)
		if idx < 0 {
			return false
		}
		// A leading non-empty segment must match at the very start.
		if i == 0 && idx != 0 {
			return false
		}
		pos += idx + len(part)
	}
	// A trailing non-empty segment must reach the end of the target.
	if last := parts[len(parts)-1]; last != "" {
		return strings.HasSuffix(target, last)
	}
	return true
}

// Append persists an additional rule to a policy file, inserting it immediately
// BEFORE the matched ask rule at beforeIdx. Under first-match-wins this shadows
// the prompting ask rule (so --always stops re-prompting) while every explicit
// deny rule ABOVE beforeIdx keeps its precedence. When beforeIdx is negative (the
// ask came from the default, so no rule matched) or out of range, the rule is
// appended at the END — after every existing rule — so it never shadows an
// explicit deny and only beats the default. This backs the `--always` choice.
func Append(path string, rule Rule, beforeIdx int) error {
	p, err := Load(path)
	if err != nil {
		return err
	}
	insertAt := beforeIdx
	if insertAt < 0 || insertAt > len(p.Rules) {
		// No matched rule (ask came from the default): append at the end so the
		// new allow rule never shadows a preceding explicit deny.
		insertAt = len(p.Rules)
	}
	// Canonical slice insert at insertAt: grow by one, shift the tail right,
	// then place the new rule. first-match-wins then fires the new allow rule
	// before the ask rule (stopping re-prompting) while rules above insertAt
	// keep their order and precedence.
	p.Rules = append(p.Rules, Rule{})
	copy(p.Rules[insertAt+1:], p.Rules[insertAt:])
	p.Rules[insertAt] = rule
	out, err := yaml.Marshal(p)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, out, 0o644)
}

// WithinScope reports whether path is confined to the rule's Scope prefix.
// A rule with no Scope imposes no confinement (returns true).
//
// Confinement is checked on the symlink-resolved paths (see confinedToScope),
// so a symlink that lives inside the scope but points outside it cannot smuggle
// a write past the sandbox.
func (r *Rule) WithinScope(path string) bool {
	if r == nil || r.Scope == "" {
		return true
	}
	return confinedToScope(r.Scope, path)
}

// atomicWriteFile writes data to path atomically: it writes to a temp file in
// the SAME directory as path, fsyncs it, applies perm, then renames it over the
// target. A crash mid-write therefore never leaves a half-written policy.yaml
// that Load would reject — readers see either the previous good state or the
// fully new state, never a torn/truncated file. The temp file is created in the
// same directory so os.Rename is a single-filesystem atomic rename (a cross-fs
// rename would fall back to copy+remove, which is not atomic). This backs both
// Append (the `--always` persist path the gate engine calls) and Save (the
// `policy rm` write path), so every persisted policy mutation is crash-safe.
//
// perm is set on the destination regardless of any pre-existing file's mode:
// os.WriteFile only applies perm on O_CREATE, so a 0o600 seed would otherwise
// survive untouched. Atomic write normalises to the requested 0o644.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".agentgate-policy-*")
	if err != nil {
		return fmt.Errorf("create temp policy in %s: %w", dir, err)
	}
	tmp := f.Name()
	// Best-effort cleanup if anything below fails; on success the temp file is
	// renamed away before this runs, so the Remove is a no-op.
	defer func() { _ = os.Remove(tmp) }()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp policy: %w", err)
	}
	// fsync the file contents before the rename so the bytes are durable when
	// the rename lands — the rename is the commit point.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp policy: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp policy: %w", err)
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return fmt.Errorf("chmod temp policy: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename temp policy over %s: %w", path, err)
	}
	return nil
}
