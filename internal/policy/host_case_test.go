package policy

import (
	"testing"

	agentctx "github.com/SuperMarioYL/agentgate/internal/context"
)

// v0.15.0 fix (fix-net-egress-host-case-bypass): host matching was
// case-sensitive, but DNS names are case-insensitive (RFC 4343) and the live
// proxy forwards the client's host string verbatim, so a deny rule was bypassed
// by any casing of the same host AND an allowlist missed an upper-case spelling
// of an allowed host. net_egress patterns are now folded before matching; exec
// command lines and fs_write paths stay case-sensitive.
func TestNetEgressBareHostCaseInsensitive(t *testing.T) {
	p := mustParse(t, `
default: allow
rules:
  - match: {action: net_egress, target_glob: "telemetry.evil.example"}
    decision: deny
`)
	// Every casing resolves to the same name at the resolver, so every casing
	// must hit the deny rule (v0.14.0 allowed all of these except the exact one).
	for _, target := range []string{
		"telemetry.evil.example:443",
		"TELEMETRY.EVIL.EXAMPLE:443",
		"Telemetry.Evil.Example:443",
		"telemetry.evil.example",
	} {
		if got := p.Resolve(agentctx.GateRequest{Action: agentctx.ActionNetEgress, Target: target}).Decision; got != Deny {
			t.Errorf("host %q must match the deny rule regardless of casing, got %s", target, got)
		}
	}

	// The leading-dot subdomain form folds too.
	sub := mustParse(t, `
default: allow
rules:
  - match: {action: net_egress, target_glob: ".evil.example"}
    decision: deny
`)
	for _, target := range []string{"a.evil.example:443", "A.EVIL.EXAMPLE:443"} {
		if got := sub.Resolve(agentctx.GateRequest{Action: agentctx.ActionNetEgress, Target: target}).Decision; got != Deny {
			t.Errorf("subdomain %q must match the leading-dot deny rule regardless of casing, got %s", target, got)
		}
	}

	// An allowlist must also accept an upper-case spelling of the allowed host
	// instead of falling through to the default.
	allowP := mustParse(t, `
default: deny
rules:
  - match: {action: net_egress, target_glob: "registry.npmjs.org"}
    decision: allow
`)
	if got := allowP.Resolve(agentctx.GateRequest{Action: agentctx.ActionNetEgress, Target: "REGISTRY.NPMJS.ORG:443"}).Decision; got != Allow {
		t.Errorf("upper-case spelling of an allowed host must be allowed, got %s", got)
	}
}

// TestNetEgressHostBoundaryStillEnforced re-asserts the v0.11.0 host-boundary
// guarantees under case folding: folding must not turn a boundary check into a
// substring check.
func TestNetEgressHostBoundaryStillEnforced(t *testing.T) {
	p := mustParse(t, `
default: deny
rules:
  - match: {action: net_egress, target_glob: "github.com"}
    decision: allow
`)
	for _, target := range []string{
		"github.com:443",
		"GITHUB.COM:443",
	} {
		if got := p.Resolve(agentctx.GateRequest{Action: agentctx.ActionNetEgress, Target: target}).Decision; got != Allow {
			t.Errorf("declared host %q should be allowed, got %s", target, got)
		}
	}
	for _, target := range []string{
		"github.com.evil.com:443",
		"GITHUB.COM.EVIL.COM:443",
		"notgithub.com:443",
		"NOTGITHUB.COM:443",
		"evilgithub.com:443",
	} {
		if got := p.Resolve(agentctx.GateRequest{Action: agentctx.ActionNetEgress, Target: target}).Decision; got == Allow {
			t.Errorf("look-alike host %q must NOT be allowed (egress allowlist bypass)", target)
		}
	}
}

// TestExecGlobStaysCaseSensitive pins the other half of the fix: folding applies
// to net_egress hosts only. Command lines and filesystem paths keep their
// case-sensitive globs (Linux paths are case-sensitive; command matching must
// not silently widen).
func TestExecGlobStaysCaseSensitive(t *testing.T) {
	p := mustParse(t, `
default: deny
rules:
  - match: {action: exec, target_glob: "npm install*"}
    decision: allow
  - match: {action: fs_write, target_glob: "/data/**"}
    decision: allow
`)
	if got := p.Resolve(agentctx.GateRequest{Action: agentctx.ActionExec, Target: "npm install chalk"}).Decision; got != Allow {
		t.Fatalf("the declared command should still match, got %s", got)
	}
	if got := p.Resolve(agentctx.GateRequest{Action: agentctx.ActionExec, Target: "NPM INSTALL chalk"}).Decision; got == Allow {
		t.Fatalf("an exec glob must stay case-sensitive, but %q matched", "NPM INSTALL chalk")
	}
	if got := p.Resolve(agentctx.GateRequest{Action: agentctx.ActionFSWrite, Target: "/DATA/x.txt"}).Decision; got == Allow {
		t.Fatalf("an fs_write glob must stay case-sensitive, but %q matched", "/DATA/x.txt")
	}
}
