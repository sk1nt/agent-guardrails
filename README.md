# agent-guardrails

Empirical guardrails mined from real agent sessions, shared by both harnesses:
Antigravity CLI (AGY) and OMP. One policy, one audit ledger, two enforcement
points.

## What it is

- **One policy** at `~/.config/agent-guardrails/policy.json`: hard gates that
  always apply, plus learned rules and per-workspace baselines mined from
  session history.
- **One audit ledger** at `~/.local/share/agent-guardrails/events.jsonl`:
  every check appends a `grade-forge`-compatible JSONL event (decision, rule,
  reason, latency).
- **Two harnesses**: an AGY plugin (`plugins/agy/`) and an OMP extension
  (`plugins/omp/`) both call the same `check` path, so a rule learned from OMP
  traffic gates AGY too, and vice versa.

## Day-1 hard gates

Seeded by `init`, enforced from day one regardless of mining state:

| Gate | Action | Covers |
|---|---|---|
| `hard-legal-paths` | `force_ask` | `~/projects/legal`, `~/projects/farol-systems/legal`, `~/wt/cos-module/legal`, `~/research` |
| `hard-secret-files` | `force_ask` | private keys, `~/.ssh/id_*`, `~/.aws/credentials`, host-ops token, basalt key, netrc |
| `hard-privilege-esc` | `force_ask` | `sudo`, `doas`, `su`, `pkexec`, `visudo`, `passwd`, `chroot`, `nsenter` |
| `hard-catastrophic-rm` | `force_ask` | recursive delete / `mkfs` / raw `dd` against root, home, or system trees |
| `hard-git-destructive` | `force_ask` | force push, `reset --hard`, `clean -fdx` |

`force_ask` escalates to a human prompt; a gate that cannot resolve fails
closed to `deny`. Everything else starts in `audit` mode: recorded, not
blocking, until mined evidence promotes it.

## Workflow: audit -> propose -> enforce

1. **Audit.** Both harnesses log every check to the ledger.
2. **Mine.** `agent-guardrails mine` scans AGY and OMP session history,
   counts tool calls, extracts command heads, write/read roots, and
   workspace baselines, and drafts candidate rules. With `--llm` it asks the
   local basalt server for a natural-language summary of what it found.
3. **Propose.** `agent-guardrails propose` packages the mined candidates into
   a Tier-2 `host-ops` proposal (`POST /api/v1/proposals`) with a diff
   against the current policy. A human approves or rejects it.
4. **Enforce.** An approved proposal lands in the policy; rules move from
   `audit` to `enforce` and start gating live tool calls.

The shipped timer (`deploy/agent-guardrails-mine.{service,timer}`) runs
`propose --llm` daily. It is a template only — install it yourself:

```sh
mkdir -p ~/.config/systemd/user
cp deploy/agent-guardrails-mine.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now agent-guardrails-mine.timer
```

## CLI

```
agent-guardrails init       # write the default policy if none exists
agent-guardrails check      # evaluate one tool-call request (harness-facing)
agent-guardrails mine       # scan session history, draft candidate rules
agent-guardrails propose    # send mined candidates to host-ops as a proposal
agent-guardrails status     # ledger stats: totals, by-rule hits, recent events
agent-guardrails version    # build version
```

## Install

```sh
make build          # bin/agent-guardrails
make test           # go vet + race tests + OMP plugin bun tests
make install-all    # bin -> ~/.local/bin, AGY plugin, OMP extension symlink
```

Individual targets: `install-bin`, `install-agy` (copies
`plugins/agy/plugin.json` + `hooks.json` to
`~/.gemini/config/plugins/agent-guardrails/`), `install-omp` (symlinks
`plugins/omp/agent-guardrails.ts` into `~/.omp/agent/extensions/`).