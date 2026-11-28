# Changelog

All notable changes to AgentGate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.15.0] - 2026-11-28

A fix train from the v0.15.0 source bug-hunt: four fixes, no new surface, no new
deps. No live GitHub demand drove this (0 open issues, 0 forks); scope is
anchored on defects reproduced against the shipped v0.14.0 binary, not invented
demand. Two of the four are fail-open: a policy typo widened a rule, and a
capitalised host slipped past a deny rule.

### Fixed

- **A misspelled policy key is now a parse error instead of a silently wider
  rule** (`fix-policy-unknown-key-fail-open`). `Parse` used `yaml.Unmarshal`,
  which ignores keys the structs do not know, and every zero value it falls back
  to means a WIDER match: `scop:` dropped a write rule's confinement (the
  in-scope-symlink-to-/etc then resolved to allow), and a misspelled `match:`
  dropped the predicate entirely so the rule allowed any exec. Decoding now uses
  `dec.KnownFields(true)`, so the typo names itself at parse time and reaches
  `policy` / `check` / `run` as a non-zero exit. Every shipped policy file still
  parses, and an empty policy file still parses as an empty policy.
- **net_egress hosts match case-insensitively**
  (`fix-net-egress-host-case-bypass`). DNS names are case-insensitive (RFC 4343)
  and the proxy forwards the client's host string verbatim, but matching compared
  it case-sensitively: a deny rule for `telemetry.evil.example` let
  `TELEMETRY.EVIL.EXAMPLE:443` through to the default, and an upper-case spelling
  of an allowed host fell through too. Host patterns are now folded before
  matching; exec command lines and fs_write paths keep case-sensitive globs, and
  the v0.11.0 host-boundary guarantees (no prefix/suffix/substring splicing) are
  unchanged.
- **`agentgate audit` no longer truncates the trail at an oversized line**
  (`fix-audit-oversized-line-truncation`). `Read` scanned with a 1 MiB
  `bufio.Scanner` cap; a longer valid entry made `Scan` stop with `ErrTooLong`,
  and the loop ended silently, dropping that entry and every entry after it while
  returning a nil error — a partial trail printed at exit 0. Lines are now read
  without a length cap; a genuinely malformed line is still skipped, and a real
  read error is returned instead of being reported as a clean end of file.
- **The invalid-decision parse error names the 1-based rule position**
  (`fix-policy-decision-error-index`). `validate()` formatted the 0-based loop
  variable, so the first bad decision was reported as `rule 0` — an index no
  table prints — while the neighbouring invalid-action error already used `i+1`.

## [0.14.0] - 2026-10-24

A fix train from the v0.14.0 source bug-hunt: three fixes, no new surface, no new
deps. No live GitHub demand drove this (0 open issues, 0 forks, stars unchanged
since the v0.13.0 ship); scope is anchored on reproduced defects, not invented
demand.

### Fixed

- **A policy rule with an unknown action kind is now rejected at parse time**
  (`fix-policy-action-kind-unvalidated`). `validate()` checked only each rule's
  `decision`, never `match.action`, so a typo like `action: net_egres` parsed
  clean and became a rule that could never fire — `Rule.matches` compares the
  action kind for equality, so the mistyped rule never matched any request while
  `agentgate policy` still listed it as an active row. An operator's deny rule
  silently protected nothing (a straight fail-open on any policy whose default is
  `allow`). `Parse`/`Load` now reject an unknown action kind, naming the rule's
  1-based position and the offending value; an empty `action` (matches any kind)
  still parses, as the shipped default policy relies on.
- **`agentgate policy rm` can now address a policy file**
  (`fix-policy-rm-missing-policy-flag`). `--policy` was registered with
  `cmd.Flags()` on the `policy` command, and cobra does not propagate
  non-persistent flags to subcommands, so `rm` had no `--policy` at all: both
  `agentgate policy --policy X rm 1` and `agentgate policy rm --policy X 1`
  exited 1 with `unknown flag: --policy`. The revoke half of the feature was
  unreachable for every policy that is not `./policy.yaml` or
  `$AGENTGATE_POLICY`. `--policy` is now a persistent flag, so both forms work.
  The same command's `--target` usage string no longer contains a backquoted
  cross-reference: pflag treats the first backquoted substring as the flag's value
  placeholder, so `policy rm --help` used to render `--target agentgate policy`.
- **The audit trail no longer credits the operator with automatic denials**
  (`fix-audit-denial-source-misattributed`). A headless `--enforce` denial of an
  `ask` rule was recorded `source=default` even though the default decision was
  never consulted, and a no-operator EOF denial (stdin closed, prompt printed
  "deny (no operator attached)") was recorded `source=operator` although no
  operator answered. `agentgate audit --json` is the machine-readable consent
  record, so it now distinguishes `enforce` and `no-operator` from `operator`
  (and documents the full vocabulary: `rule`, `default`, `scope`, `operator`,
  `no-operator`, `always`, `enforce`). Every non-allow choice still resolves to
  deny — the fail-closed posture is unchanged.

## [0.13.0] - 2026-09-17

A fix train from the v0.13.0 source bug-hunt: four fixes, no new surface, no new
deps. No live GitHub demand drove this (0 open issues); scope is anchored on
reproduced defects, not invented demand.

### Fixed

- **The shebang interpreter hop no longer re-enters the shim PATH and re-prompts
  the same allowed exec** (`fix-shebang-reentry-double-prompt`). npm/pip/gem are
  universally `#!/usr/bin/env node|python3|ruby` wrapper scripts; the kernel's
  binfmt handler re-execs them through `/usr/bin/env` USING the shimmed
  environment, so `env` resolved the interpreter via the shim dir and the broker
  prompted AGAIN for the very command the operator had just allowed. With a
  single piped answer the same action was then denied at EOF and the approved
  install never ran (also defeating `--always` persistence end-to-end). `execReal`
  now resolves the `env <interp>` shebang itself and execs the REAL interpreter
  directly (fail-soft for every other shebang form); the interpreter's own
  children still inherit the shimmed PATH and stay gated.
- **The demo workflow's gif commit survives a race with main**
  (`fix-demo-workflow-tag-push-rejected`). The workflow pushed `HEAD:main` from a
  detached tag HEAD; any commit landing on main during the multi-minute render
  made the push a non-fast-forward rejection — this fired at the v0.12.0 tag
  (gh run 33591370724) and the gif commit was lost. The step now fetches
  origin/main and rebases the single gif commit before pushing (never force-push).
- **Backfilled the missing CHANGELOG entries for shipped v0.9.0 and v0.10.0**
  (`fix-changelog-missing-v0.9-v0.10`). Both versions shipped as GitHub releases
  (2026-07-28 / 2026-08-21) but carried no `## [0.9.0]` / `## [0.10.0]` entries —
  the header list jumped `[0.11.0]` -> `[0.8.0]`. A regression test now asserts
  every shipped version has a CHANGELOG header.
- **Stopped shipping windows binaries the runtime cannot support**
  (`fix-windows-release-overclaim`). The release published windows zip archives
  even though the README declares Linux | macOS only and the runtime is
  POSIX-only (`#!/bin/sh` shims; `syscall.Exec` returns EWINDOWS unconditionally
  on windows). `.goreleaser.yaml` now builds linux+darwin only.

## [0.12.0] - 2026-09-02

A provenance-consistency release: one fix, no new surface, no new deps. The
v0.11.0 site refresh never landed — `web/site.json` `content_version` was still
`"v0.10.0"` on both the v0.11.0 tag and `origin/main` while the binary reported
`0.11.0`, so the live product site claimed stale `v0.10.0` content provenance.

### Fixed

- **Bumped the drifted `web/site.json` content_version to match the shipped
  binary.** All four provenance surfaces are now at `0.12.0`: the `VERSION`
  file, the `main.version` var, `web/site.json` `content_version` (normalised
  from the `"v0.10.0"` form to the binary's no-`"v"` format), and the
  CHANGELOG. A new Go lockstep test (`TestVersionProvenanceLockstep`,
  `cmd/agentgate/version_lockstep_test.go`) asserts the site
  `content_version` (with any leading `"v"` stripped) equals the `main.version`
  package var, so the drift cannot silently recur on a future release.

### Notes

- The v0.11.0 bug-hunt verified the net gate is correct on both CONNECT and
  non-CONNECT paths (a probe confirmed Go's `http.Server` normalises `r.Host`
  to the request-URI host, so the policy check and the dial target always agree
  — no host-spoofing bypass) and `go vet`/`gofmt`/`go test ./...` are clean, so
  no logic-bug fix is shipped this round (evidence before speculation).

## [0.11.0] - 2026-08-25

A net-gate integrity release: one fix, no new surface, no new deps. The theme
is that the net gate's contract — every egress host is resolved against the
policy via the agentgate redirect proxy — must hold even when the operator's
environment pre-approves bypass hosts.

### Fixed

- **The net gate no longer honours an inherited `NO_PROXY` bypass list.**
  `childEnv` (`internal/wrap/spawn.go`) replaced the operator's
  `HTTP_PROXY`/`HTTPS_PROXY` with the agentgate redirect proxy when the net gate
  was on, but `NO_PROXY`/`no_proxy` were inherited verbatim. The wrapped agent's
  HTTP client uses `http.ProxyFromEnvironment`, which honours `NO_PROXY`, so any
  host the operator pre-approved for direct connection (e.g.
  `127.0.0.1,localhost,.internal.corp`) connected DIRECTLY past the redirect
  proxy and its host check — silently defeating the gate for exactly the hosts an
  operator pre-approved. When the net gate is active, `NO_PROXY`/`no_proxy` are now
  dropped (and not re-added) so no host is exempted and every egress is mediated
  by the gate; the `--no-net` (gate off) path is unchanged and still preserves the
  operator's bypass list.

## [0.10.0] - 2026-08-21

A `--always`-integrity release: two fixes, no new surface, no new deps. Both
defects lived on the path that turns an operator's `[A]lways` choice into a
persisted rule.

### Fixed

- **A failed `--always` persist is no longer silently swallowed after the prompt
  already said "remembered"** (`fix-always-persist-swallow-misleads-operator`).
  `appendAlwaysRule` dropped the policy `Append` error (disk full, permission,
  file corrupted between Load and write), so the operator was told
  "allowed + remembered" while nothing was persisted — the next same-kind action
  re-prompted and the audit row claimed Source="always" for a rule that never
  landed. The persist error is now surfaced on stderr ("rule NOT remembered"),
  the audit row is attributed to the operator's live choice, and the action
  itself stays allowed.
- **An `--always` allow rule no longer shadows explicit deny rules**
  (`fix-always-rule-prepend-shadows-explicit-deny`). `policy.Append` prepended
  the new allow at the FRONT of the rule list, so under first-match-wins it
  overrode every preceding explicit deny on any custom policy that denied a
  sub-pattern of an ask rule (allow `npm install <legit>` once → `deny exec *npm
  install evil*` silently bypassed). The allow rule is now inserted immediately
  BEFORE the matched ask rule: deny rules above keep precedence, the prompting
  ask rule is shadowed so `--always` stops re-prompting, and the default remains
  the last resort.

## [0.9.0] - 2026-07-28

A security-truth fix train: five fixes, no new surface, no new deps. Three are
re-lands of v0.7.0 fixes whose file:line verification showed the pre-fix code
still in the shipped binary; two are fresh from the source bug-hunt.

### Fixed

- **`agentgate audit` stays readable when one JSONL line is malformed or
  truncated** (`fix-audit-read-malformed-line`). The reader decoded with
  `json.NewDecoder` + `for dec.More()` and aborted on the FIRST bad line, so a
  single torn trailing entry (the common SIGKILLed-agent case) made the whole
  audit log unreadable. The read is now a per-line scanner that skips and
  continues, returning the valid entries.
- **`[A]lways` on a net_egress action persists the bare host, not the verbatim
  `host:port`** (`fix-always-netegress-hostport-verbatim`). The runtime net
  target is `host:port` (built by the redirect proxy), so `[A]lways` on
  `registry.npmjs.org:443` only re-matched `:443` and `:80` re-prompted. The
  persisted glob is now the bare host; `hostTokenMatch` covers any port and
  still rejects suffix/prefix host attacks.
- **`agentgate run --no-net` no longer strips the operator's HTTP(S)_PROXY**
  (`fix-no-net-strips-operator-proxy`). The child env dropped all four proxy
  vars unconditionally and only re-added the redirect proxy when the net gate
  was on, so under `--no-net` an operator behind a corporate/forward proxy lost
  upstream connectivity with no notice. The drop is now conditional on the net
  gate being active.
- **Piped/typed-ahead prompt answers are no longer silently denied**
  (`fix-prompt-ask-per-call-bufio-reader-drops-answers`). Each `Ask` built a
  fresh `bufio.Reader`, whose first fill can pull more than one line — the bytes
  for the second answer sat in a discarded buffer and the next prompt saw EOF
  ("no operator attached") and denied. One buffered reader is now reused across
  prompts.
- **The prompt no longer claims "remembered" for an `[A]lways` choice that was
  never persisted** (`fix-always-without-policy-file-lies-remembered`). Without a
  policy file (built-in default) persistence is disabled; the prompt now says
  "allowed (not remembered — run `agentgate init`)" instead of a false
  "allowed + remembered".

### Notes

- License prose reconciled with the shipped Apache-2.0 LICENSE (earlier docs
  said MIT).

## [0.8.0] - 2026-07-25

A truth-and-durability release: three fixes, no new surface, no new deps. The
theme is that a gate's documented claims, its persisted state, and its shipped
policy must all actually do what they say.

### Fixed

- **The exec gate no longer claims to intercept every subprocess.** The README
  (architecture overview + m1 roadmap line, both languages) said the gate
  "intercepts every subprocess" an agent spawns. In fact `wrap.InterceptedCommands`
  only shims a hardcoded list (npm/pnpm/yarn/bun, pip/pip3/uv/poetry, gem/cargo/go,
  node/python/python3/ruby, curl/wget). The docs now honestly scope the exec claim
  to that configured shim list and call out that custom binaries and direct shell
  spawns run ungated — universal exec interposition is on the roadmap. `spawn.go`
  is unchanged; this is a docs/truth fix only.
- **Persisted policy writes are now atomic.** `policy.Append` (the `--always`
  persist path the gate engine calls) and `policy.Save` (the `agentgate policy rm`
  write path) used plain `os.WriteFile`, so a crash mid-write left a torn /
  truncated `policy.yaml` that `Load` would then reject — an operator's granted
  rules could vanish on the next restart. Both now write to a temp file in the
  same directory, `fsync`, `chmod`, and `os.Rename` over the target, so readers
  see either the previous good state or the fully new state, never a partial.
  The destination mode is normalised to 0o644 regardless of any pre-existing
  file's mode (the old `os.WriteFile` only applied `perm` on create, leaving a
  stricter seed untouched).
- **`fs_write` `target_glob` now expands env vars.** `Rule.matches` matched a
  rule's `TargetGlob` literally, while `scope.go` already expanded env vars in a
  `Scope`. The shipped `$PWD/**` allow rule in `policy.default.yaml` and
  `policy.yaml.example` was therefore a dead letter: a literal `$PWD/**` is not
  a prefix of any real path, so it matched nothing. `matches` now applies
  `os.ExpandEnv` to the glob before `globMatch`, mirroring `scope.go`, so
  `$PWD/**` genuinely covers the working directory.

## [0.7.0] - 2026-07-21

A correctness and durability release: three verified, revert-tested defects from
the source bug-hunt. No new surface, no new deps. The theme is that a gate's
promises and its operator's environment should survive real-world failure modes.

### Fixed

- **`agentgate audit` no longer goes unreadable after a crash.** The audit log
  reader aborted on the first malformed JSONL line, and `agentgate audit`
  treated any error as fatal — so a single truncated trailing entry (the common
  case when an agent run is SIGKILLed mid-write) made the entire audit trail
  unreadable. `Read` now walks the file line by line, skips and counts malformed
  lines, and returns every valid entry before and after the bad one. An
  append-only log's value is durability; one truncated byte must not nuke it.
- **`--always` on a network egress now persists the bare host, not a
  port-locked `host:port` glob.** At runtime a `net_egress` target is `host:port`
  (the redirect proxy passes `r.Host`, which is `host:port` for a CONNECT), so
  `[A]lways` on `registry.npmjs.org:443` previously matched only `:443` and
  re-prompted on `:80` (HTTP / an HTTPS→HTTP redirect, both common for registry
  mirrors) — the same verbatim-target class v0.4.0 fixed for exec. The
  persisted glob now strips the port; the host matcher already rejects
  suffix/prefix splices, so a bare host is safe and covers any port.
- **`agentgate run --no-net` no longer strips the operator's proxy.** The
  child environment dropped every pre-existing `HTTP(S)_PROXY` variable
  unconditionally, even when the net gate was off — so an operator behind a
  corporate or upstream proxy had it silently removed and the agent's egress
  broke. The drop is now conditional on the net gate being on; under `--no-net`
  the operator's proxy is preserved.

## [0.6.0] - 2026-07-04

A security-truth release: four fail-open / false-enforcement defects fixed, plus a
ready-to-use supply-chain policy cookbook. The theme is honesty — a gate should
enforce exactly what it claims, and fail closed when it can't.

### Fixed

- **`fs_write` no longer claims runtime enforcement it doesn't have.** The README
  said writes outside the project root were denied and `agentgate init` shipped a
  blanket `deny fs_write` catch-all — but no runtime path ever invoked the
  filesystem gate (it only ran under `agentgate check` and unit tests). `fs_write`
  is now documented as **CHECK/DRY-RUN-ONLY**: the default policy drops the
  misleading catch-all, the README security section states the real status, and
  true runtime write interposition (ptrace/eBPF/LD_PRELOAD) is on the v0.7.0+
  roadmap. Only `exec` and `net_egress` are runtime-enforced today.
- **The shim now fails CLOSED when the broker is unreachable.** Previously, if a
  process was under `agentgate run` (broker socket set) but the broker couldn't be
  reached — a crashed or killed parent — the shim ran the command **ungated**. A
  security gate must never silently disable itself: the shim now refuses (exit 126,
  no exec) with a clear notice, symmetric with the existing deny path.
- **The example policy's dangerous-one-liner rule actually fires now.** The shipped
  `policy.yaml.example` used `target_glob: "*curl*|*sh*"`, but the glob matcher has
  no `|` alternation (`filepath.Match` treats `|` as a literal), so that rule denied
  *neither* a bare `curl http://evil` *nor* `wget ... | sh`. It's replaced with
  glob-correct separate `*curl*` / `*wget*` deny rules, and a comment warns that `|`
  is literal so the mistake isn't reintroduced.
- **The network gate no longer silently disappears on a bind failure.** If the
  redirect proxy failed to bind, `agentgate run` swallowed the error and ran the
  agent with no proxy env — egress went out completely ungated, with no notice. It
  now fails closed: the run errors out (non-zero exit) and tells you to fix the bind
  or pass `--no-net` to disable the gate deliberately.

### Added

- **Supply-chain policy cookbook (`examples/policies/supply-chain.yaml`).**
  Ready-to-use, glob-correct `policy.yaml` recipes for real supply-chain attack
  behavior — deny `curl`/`wget` fetch-and-run one-liners, surface every dependency
  install, allowlist registries and deny undeclared egress. Copy the file (or paste
  the rules you want), then validate with `agentgate check`. A new README "Cookbook"
  section links each recipe to the attack it stops.
- **Reinforced boundary.** The out-of-scope ban now explicitly forbids learned /
  self-tuning authorization boundaries — AgentGate's decisions stay explicit and
  human-authored, never learned.

## [0.5.0] - 2026-07-02

Closes the inspect→edit loop `agentgate policy` opened: you can now revoke a
persisted rule from the CLI, so taking back an over-broad `[A]lways` grant is as
easy as making it was.

### Added

- **`agentgate policy rm` — revoke a persisted rule.** `agentgate policy` (v0.4.0)
  let you *see* every rule the gate enforces, but taking one back still meant
  hand-editing `policy.yaml`. `agentgate policy rm <index>` removes the rule at the
  1-based index the listing prints, and `agentgate policy rm --action <kind>
  --target <glob>` removes a rule by an exact action + target-glob match. The removed
  rule and the updated effective table are printed. An out-of-range index, the
  default row (`*`), a no-match, or a non-numeric index prints a clear error and
  exits non-zero **without modifying the policy file**; when no `policy.yaml` exists
  yet it points you at `agentgate init` rather than pretending to edit the built-in
  default. Once removed, the same-kind actions the rule used to auto-allow return to
  prompting / the default decision — the grant is genuinely revoked. Removal only:
  rewriting or reordering a rule stays remove-then-re-add or a hand-edit. No new
  dependencies; single binary preserved.

## [0.4.0] - 2026-06-29

Makes standing permissions trustworthy: `[A]lways` on a command now actually
sticks across that kind of command, and you can finally see every rule the gate
will enforce.

### Added

- **`agentgate policy` — show the effective rule set.** Prints every rule's
  action, target glob, decision, and scope in first-match-wins order, plus the
  default applied when none match — including rules an `--always` choice appended,
  so you can review what you've granted instead of trusting an invisible, growing
  rule set. `agentgate policy --explain --action <kind> <target>` resolves a single
  hypothetical action and reports which rule it hits, reusing the same
  side-effect-free resolver as `agentgate check`.

### Fixed

- **`--always` on an exec action only ever re-matched the exact command line.**
  Choosing `[A]lways` on `npm install left-pad` persisted the verbatim joined
  command (`"npm install left-pad"`) as the rule's target glob. That string has no
  wildcards, so the next install — `npm install chalk`, or even
  `npm install left-pad --save` — failed to match and re-prompted, defeating the
  whole point of `--always`. AgentGate now derives a re-usable glob anchored on the
  binary and its first subcommand (`npm install*`), so an `[A]lways` covers
  later installs of the same kind without re-broadening to a different binary
  (`pip install …` still asks). Filesystem (`dir/**`) and network (host token)
  `--always` rules are unchanged.

[0.4.0]: https://github.com/SuperMarioYL/agentgate/releases/tag/v0.4.0

## [0.3.0] - 2026-06-19

Hardens the filesystem sandbox, tightens path-glob matching, and makes AgentGate
usable in CI.

### Added

- **`agentgate run --enforce` — headless default-deny for CI.** With no operator
  present, `--enforce` runs the engine with no prompter, so every `ask` resolves
  to `deny` (deny-by-default) and the run never blocks on a TTY. AgentGate now
  fits in a pipeline step where there is no one to answer a prompt. `--always`
  persistence is disabled in this mode (there is no operator to choose `[A]lways`).
- **`agentgate audit` query filters.** `--decision allow|deny|ask`, `--action
  exec|fs_write|net_egress`, and `--since <when>` narrow the trail so you can
  answer "what got blocked?" without grepping. `--since` accepts an RFC3339
  timestamp, a date (`2026-06-19`), or a duration ago (`2h`, `30m`). `--json`
  emits the raw JSONL passthrough for piping into other tools.

### Fixed

- **Filesystem sandbox escape via an in-scope symlink.** `WithinScope` /
  `CheckWrite` confined `fs_write` on the lexical absolute path only and never
  resolved symlinks, so a symlink living inside the declared scope but pointing
  outside it let a write escape the sandbox while still presenting an in-scope
  path. Scope confinement now resolves the scope root and the target's deepest
  existing ancestor with `filepath.EvalSymlinks` before computing the relative
  path, and rejects a target that resolves outside scope.
- **`**` path-glob suffix over-matching as a substring.** A `**` glob accepted
  its suffix anywhere in the target, so `/proj/**.env` also matched
  `/proj/.env.backup/passwd`, silently widening allow/scope rules past intent. A
  non-empty `**` suffix now must anchor to the end of the target — the same
  over-match class the v0.2.0 host-token fix closed, here for path globs.

[0.3.0]: https://github.com/SuperMarioYL/agentgate/releases/tag/v0.3.0

## [0.2.0] - 2026-06-19

First feature iteration on top of the initial release.

### Added

- **`agentgate check` — dry-run the policy.** Resolve a hypothetical action
  against the policy and print the decision (`allow` / `deny` / `ask`) plus how
  it was reached, without running any subprocess, dialing any host, or writing to
  the audit log. `agentgate check --action exec -- npm install left-pad`,
  `--action net_egress telemetry.evil.example:443`, and
  `--action fs_write /etc/passwd` let you sanity-check a policy before trusting an
  agent to it. Backed by a side-effect-free `Engine.Explain` that reproduces the
  same decision — scope downgrades included — that the live gate would apply.
- **Subdomain egress rules.** A leading-dot host token (`.github.com`) now scopes
  a `net_egress` rule to a subdomain tree (`api.github.com`) without matching the
  bare apex.

### Fixed

- **Egress allowlist bypass via substring host matching.** A bare host token in a
  `net_egress` rule matched any target that merely *contained* it, so an allow
  rule for `github.com` also permitted egress to `github.com.evil.com` (suffix
  splice), `notgithub.com` (prefix splice), and `evilgithub.com`. Host tokens now
  match on a host boundary — the whole target or the host part of a `host:port` —
  closing the exfiltration path the egress gate exists to block.

[0.2.0]: https://github.com/SuperMarioYL/agentgate/releases/tag/v0.2.0

## [0.1.0] - 2026-06-13

First public release. A runtime, per-action host sandbox for the subprocesses a
coding agent spawns — Linux + macOS, single binary, no daemon.

### Added

- **m1 — wrap & gate exec.** `agentgate run -- <agent command>` wraps an agent
  process and intercepts the subprocesses it spawns (npm/pip/uv/cargo/go
  installs, `node`/`python`/`ruby` scripts, `curl`/`wget`). Each spawned command
  is paused and resolved against the policy before it runs, with the agent's
  intent string surfaced in the prompt. A denied subprocess never executes; an
  allowed one runs normally. Interception is portable and ptrace/libpcap-free: a
  PATH shim forwards each intercepted command to a unix-socket broker that owns
  the gate decision.
- **m2 — scope filesystem & network.** A `policy.yaml` confines filesystem
  writes to declared paths (`scope:`) and gates network egress per host through a
  localhost redirect proxy wired into the agent via `HTTP(S)_PROXY`; an
  undeclared host is blocked with a 403 before any real dial. Every decision is
  appended to an append-only JSONL audit log readable via `agentgate audit`.
- **m3 — DSL & persistence.** The `allow` / `deny` / `ask` policy DSL with
  first-match-wins ordering, `**` multi-segment globs, and command-line `*`
  globs. The interactive prompt offers `[a]llow` / `[d]eny` / `[A]lways`; the
  `--always` choice persists an allow rule back to the policy file so steady
  state is near-silent. `agentgate init` drops a sensible default policy. A 60s
  asciinema demo (`docs/demo.cast`) shows a paused install and a blocked egress.

### Security

- The prompt fails closed: an `ask` decision with no operator attached (EOF /
  non-interactive) resolves to **deny**, never allow.

[0.1.0]: https://github.com/SuperMarioYL/agentgate/releases/tag/v0.1.0
