# 🚀 Launch Check for AI-Built Apps

**One command before you launch.** A deterministic, 100% local scanner that
finds the mistakes that actually cost AI-built apps money — secret keys in
browser code, wide-open database rules, paid API routes anyone can drain,
unsigned webhooks — and returns a reproducible verdict with **file + line
evidence** for every finding.

- **No AI, no account, no network.** Your code never leaves your machine.
- **Same project, same verdict, every run.** No model, no tokens, no guessing.
- **Never says "safe".** The best verdict is `NO BLOCKERS FOUND`, and anything
  static analysis cannot prove goes on a manual-check list — never auto-passed.

▶ **Live demo:** https://noctsaku.github.io/launch-check/ — try the leaky and
clean samples, or scan your own project folder right in the page.

## Why this exists

Most "vibe-coding security check" tools today are AI-agent skills/checklists
(e.g. benavlabs/vibe-check, igor-batrakov/ship-check): useful, but they need an
agent and tokens, and the verdict depends on the model that day. Launch Check
is the deterministic floor underneath that: plain pattern checks with evidence
you can click through, runnable in CI, free forever. It is **not** a pentest
replacement — the manual checks it prints are part of the launch.

## What it checks

| Check | Severity | Example |
|---|---|---|
| Secret keys hardcoded in client code (Stripe `sk_`, OpenAI/Anthropic keys, private keys, AWS/GitHub/Slack tokens…) | critical | `sk-…` inside a `"use client"` component |
| Secrets behind public env vars (`NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` + `SERVICE_ROLE`/`SECRET`/`PRIVATE`…) | critical | `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=…` |
| Supabase `service_role` referenced from client code | critical | bypasses RLS for every visitor |
| `.env` present with no `.gitignore` / not covered by it | critical / high | one `git add .` leaks everything |
| Firestore/Storage rules `allow read, write: if true` | critical | whole internet can delete your data |
| RLS disabled; policies with `using (true)`; tables created without enabling RLS | critical / high | anon key reads every row |
| Paid AI/API called directly from the browser | critical | your key + your bill, public |
| Paid API route with no auth check and/or no rate limit | high / medium | strangers drain your budget |
| Webhook handler with no signature verification | high | fake "payment succeeded" events believed |
| State-changing API route with no auth check found | medium | anyone may call it |
| CORS `origin: *` (worse with credentials) | medium / high | any site calls your API as your users |
| File upload with no type/size limit | medium | storage filled, executables dropped |
| Debug mode on; stack traces in responses | medium | internals leaked to visitors |
| No security headers where config makes it checkable (`next.config`, `vercel.json`, `netlify.toml`) | low | clickjacking / injection surface |

Publishable keys (`pk_…`, Supabase anon key) are reported as **info**, not
blockers — they are designed to be public, and are only as safe as your rules.

### Manual checks (never auto-passed)

Every report ends with things static analysis cannot prove, with exact steps:
auth on every route while logged out, IDOR between two accounts, production
env vars, RLS/rules actually deployed in the live database, spend caps in
provider dashboards, webhook secret match, backups, error monitoring. The
list adapts to your stack (Supabase/Firebase/paid APIs/webhooks detected).

## Verdicts & exit codes

- `NOT READY TO LAUNCH` — any critical finding → exit `1`
- `READY WITH WARNINGS` — high/medium findings → exit `0` (or `1` with `--fail-on warning`)
- `NO BLOCKERS FOUND` — nothing above low/info → exit `0`

## Usage

Requires Node ≥ 18. Zero dependencies — nothing to install.

```bash
# scan a project
node launch-check.mjs ./my-app

# machine-readable report
node launch-check.mjs ./my-app --json

# CI gate: fail on warnings too
node launch-check.mjs ./my-app --fail-on warning
```

`node_modules`, `.git`, build output and binary files are skipped; files over
512 KB are ignored. Evidence lines are redacted — a full secret never appears
in the report.

Or use the [browser demo](https://noctsaku.github.io/launch-check/): drop your
project folder, pick files, or paste a single file. Everything runs locally
in the page; the demo and the CLI share one tested core
(`scripts/build-demo.mjs` regenerates `index.html` from it).

## Samples

Two built-in samples (all key-like values fake, assembled at runtime) —
see [examples/sample-projects.md](examples/sample-projects.md):

- **Leaky** → `NOT READY TO LAUNCH` (5 critical, 2 high, 1 low)
- **Clean** → `NO BLOCKERS FOUND` (1 info: the publishable anon key)

## Tests

```bash
npm test        # node --test
```

31 tests: both samples, every check above (positive and negative cases),
commented-out code not flagging, evidence redaction, determinism, CLI exit
codes, `--json`, `--fail-on warning`, and `node_modules` skipping.

## Honest limits

- Pattern-based static analysis: it can miss cleverly hidden problems and can
  flag intentionally-public routes (it says so when it does).
- It reads the repo, not your live database or provider dashboards — hence the
  manual checks.
- Framework coverage is strongest for Next.js / Supabase / Firebase / Stripe /
  OpenAI-style stacks, which is where most AI-built apps live.

## License

MIT — see [LICENSE](LICENSE).
