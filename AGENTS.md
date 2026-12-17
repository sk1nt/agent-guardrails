# Repository Guidelines

## Main Objective & Standing Standards

**Main Objective:** Empirical guardrails mined from real agent sessions, shared by both harnesses (AGY + OMP): one policy, one audit ledger, two enforcement points. **Governance-cluster freeze (2026-12-16):** no independent feature work — update only when `repofence` or `splitlane` directly requires it; new governance capability belongs in the product repos. Flag off-objective requests before writing code.

**Language & Pinning:** Go only for the binary (`module agent-guardrails`, `go 1.26.8`, toolchain go1.26.8 linux/amd64 — matches the box). The OMP plugin is the single sanctioned TS/JS exception, tested with bun (`/home/rwest/.bun/bin/bun test`). No Python in this repo. No pins beyond the go directive; any future pin needs a documented technical reason.

**Standing Rules** (full list: `/home/rwest/projects/AGENTS.md`):
- Read all relevant code; clean, compact, non-redundant code is king.
- Latest drivers/runtimes/packages/pip by default; pins require documented reason.
- Fan out agents (check `qwen_pool_status`, max 4/GPU replica); verification at minimum, intake expected.
- 6-way parallel optimization pass per coding task; adopt only measured green wins.
- Fast box — never lazy, never cut corners.
- Empirical evidence only — zero assumptions about repo state, versions, processes, tests.
- Go first; Python for training only (none here).
- Training artifact hygiene — delete intermediates that do not help the next run.
- `/home/rwest/scratch` erased nightly; never `/tmp`, never repo `.scratch/`.
- Flag off-objective requests before coding (see freeze above).
- Offer cleanup/commit/push before changing a dirty or unpushed tree.
- Prove running parity — installed bin, AGY plugin, OMP extension symlink, timer — not unit tests alone, or state it was not reloaded.
- Zero build/cache/tool garbage in git (`bin/` is gitignored; no `*.out`, `coverage.txt`).
- Honest gates only — no `#[allow]`, no weakened thresholds, no fabricated passes; skips name the missing prerequisite.
- Verify live post-conditions (remote SHA, test count > 0, ledger writes) — never trust exit 0 alone.
- Root-cause over band-aids; delete dead code once zero consumers are proven.
- Check GPU/pool occupancy before heavy jobs.
- Three strikes: 3rd identical `(tool, refusal class, target)` failure — stop, report verbatim.
- Non-redundant AGENTS.md pointing to `/home/rwest/projects/AGENTS.md`.

## Verified Layout & Commands

Measured 2026-12-16 on disk (clean tree, `main`, HEAD `38a9aef`):

```
cmd/agent-guardrails/   main.go + main_test.go — CLI: init/check/mine/propose/status/version
internal/audit/         ledger logger (gradeforge-compatible JSONL) + test
internal/miner/         session-history miner + optional --llm summary + test
internal/policy/        defaults, eval, redact, store, types + test — policy.json engine
internal/propose/       host-ops proposal client (POST /api/v1/proposals) + test
plugins/agy/            plugin.json + hooks.json (AGY enforcement point)
plugins/omp/            agent-guardrails.ts (OMP extension) + agent-guardrails.test.ts
deploy/                 agent-guardrails-mine.{service,timer} — daily propose --llm template
bin/                    build output, gitignored
```

Runtime state (not in repo): policy `~/.config/agent-guardrails/policy.json`, ledger `~/.local/share/agent-guardrails/events.jsonl`.

```sh
make build        # go build -o bin/agent-guardrails ./cmd/agent-guardrails
make test         # go vet ./... && go test -count=1 -race -v ./... && (cd plugins/omp && bun test)
make install-all  # bin -> ~/.local/bin, AGY plugin copy, OMP extension symlink
make install-timer
```

Narrow checks: `go test ./internal/policy/` for engine changes; `cd plugins/omp && /home/rwest/.bun/bin/bun test` for the extension. Live parity after install: `~/.local/bin/agent-guardrails status`, and the OMP extension symlink at `~/.omp/agent/extensions/agent-guardrails.ts`.