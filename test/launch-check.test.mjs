import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { scanProject, sampleProject, formatReport } from "../launch-check.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "launch-check.mjs");
const fake = (a, b) => a + b;
const scan = (files) => scanProject(files);
const has = (r, re) => r.findings.some((f) => re.test(f.title));

test("leaky sample: NOT READY TO LAUNCH with planted criticals", () => {
  const r = scan(sampleProject("leaky"));
  assert.equal(r.verdict, "NOT READY TO LAUNCH");
  assert.ok(r.counts.critical >= 4);
  assert.ok(has(r, /service_role|SERVICE_ROLE/i));
  assert.ok(has(r, /Firestore.*allows anyone/));
  assert.ok(has(r, /Paid AI\/API called directly from client/));
  assert.ok(has(r, /no auth check and no rate limit/));
  assert.ok(has(r, /Webhook handler with no signature/));
});

test("clean sample: NO BLOCKERS FOUND, only info", () => {
  const r = scan(sampleProject("clean"));
  assert.equal(r.verdict, "NO BLOCKERS FOUND");
  assert.equal(r.counts.critical + r.counts.high + r.counts.medium, 0);
});

test("verdict never claims safe/secure", () => {
  for (const k of ["leaky", "clean"]) {
    assert.doesNotMatch(scan(sampleProject(k)).verdict, /safe|secure/i);
  }
});

test("evidence is redacted — full secret never appears", () => {
  const secret = fake("sk-", "proj-abcdefghijklmnopqrstuvwxyz012345");
  const r = scan([{ path: "src/components/X.tsx", content: `"use client";\nconst k = "${secret}";` }]);
  assert.ok(r.findings.length > 0);
  assert.ok(!JSON.stringify(r.findings).includes(secret));
});

test("publishable Stripe key is info, not critical", () => {
  const r = scan([{ path: "src/components/Pay.tsx", content: `"use client";\nconst pk = "${fake("pk_live_", "abcdefghijklmnop")}";` }]);
  assert.equal(r.counts.critical, 0);
  assert.ok(has(r, /publishable key present/i));
});

test("Stripe secret key in client code is critical", () => {
  const r = scan([{ path: "src/components/Pay.tsx", content: `"use client";\nconst k = "${fake("sk_live_", "abcdefghijklmnop")}";` }]);
  assert.ok(r.findings.some((f) => f.severity === "critical" && /Stripe live secret/.test(f.title)));
});

test("secret in server file is high, not critical", () => {
  const r = scan([{ path: "src/lib/server.ts", content: `const k = "${fake("sk_live_", "abcdefghijklmnop")}";` }]);
  assert.ok(r.findings.some((f) => f.severity === "high"));
  assert.equal(r.counts.critical, 0);
});

test("public env var with SECRET in name is critical", () => {
  const r = scan([{ path: ".env.local", content: "VITE_API_SECRET=supersecretvalue123\n" },
                  { path: ".gitignore", content: ".env*\n" }]);
  assert.ok(r.findings.some((f) => f.severity === "critical" && /VITE_API_SECRET/.test(f.title)));
});

test("placeholder values in .env.example are not flagged as secrets", () => {
  const r = scan([{ path: ".env.example", content: "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=your-service-role-key\n" }]);
  assert.equal(r.counts.critical, 0);
});

test(".env without .gitignore is critical; covered .env is only low", () => {
  const noIgnore = scan([{ path: ".env", content: "A=1\n" }]);
  assert.ok(noIgnore.findings.some((f) => f.severity === "critical" && /\.env/.test(f.title)));
  const covered = scan([{ path: ".env", content: "A=1\n" }, { path: ".gitignore", content: ".env*\n!.env.example\n" }]);
  assert.equal(covered.counts.critical, 0);
  assert.ok(covered.findings.some((f) => f.severity === "low"));
});

test(".gitignore that does not cover .env is high", () => {
  const r = scan([{ path: ".env.local", content: "A=1\n" }, { path: ".gitignore", content: "node_modules\n" }]);
  assert.ok(r.findings.some((f) => f.severity === "high" && /not covered/.test(f.title)));
});

test("Firestore open rule critical; auth rule clean", () => {
  const open = scan([{ path: "firestore.rules", content: "match /x/{id} { allow read, write: if true; }" }]);
  assert.ok(open.findings.some((f) => f.severity === "critical"));
  const locked = scan([{ path: "firestore.rules", content: "match /x/{id} { allow read, write: if request.auth != null; }" }]);
  assert.equal(locked.counts.critical, 0);
});

test("commented-out open rule does not flag", () => {
  const r = scan([{ path: "firestore.rules", content: "// allow read, write: if true;\nmatch /x/{id} { allow read: if request.auth != null; }" }]);
  assert.equal(r.counts.critical, 0);
});

test("RLS disabled is critical; using (true) policy is high", () => {
  const r = scan([{ path: "supabase/migrations/1.sql", content:
    "alter table public.notes disable row level security;\ncreate policy p on public.notes using (true);" }]);
  assert.ok(r.findings.some((f) => f.severity === "critical" && /RLS|Row Level/.test(f.title)));
  assert.ok(r.findings.some((f) => f.severity === "high" && /using \(true\)/.test(f.title)));
});

test("table without RLS in migration is high; with RLS is clean", () => {
  const bad = scan([{ path: "db/001.sql", content: "create table public.notes (id uuid);" }]);
  assert.ok(bad.findings.some((f) => f.severity === "high" && /without enabling RLS/.test(f.title)));
  const good = scan([{ path: "db/001.sql", content:
    "create table public.notes (id uuid);\nalter table public.notes enable row level security;" }]);
  assert.equal(good.counts.high, 0);
});

test("paid API route: auth+limit clean, one missing medium, both missing high", () => {
  const base = 'import OpenAI from "openai";\nconst o = new OpenAI();\n';
  const both = scan([{ path: "src/app/api/gen/route.ts", content: base +
    "export async function POST(req) { const u = await auth(); await ratelimit.limit(u.id); return o.chat.completions.create({}); }" }]);
  assert.equal(both.counts.high + both.counts.medium, 0);
  const one = scan([{ path: "src/app/api/gen/route.ts", content: base +
    "export async function POST(req) { const u = await auth(); return o.chat.completions.create({}); }" }]);
  assert.ok(one.findings.some((f) => f.severity === "medium" && /rate limit/.test(f.title)));
  const none = scan([{ path: "src/app/api/gen/route.ts", content: base +
    "export async function POST(req) { return o.chat.completions.create({}); }" }]);
  assert.ok(none.findings.some((f) => f.severity === "high"));
});

test("webhook with signature verification is clean", () => {
  const r = scan([{ path: "src/app/api/webhook/route.ts", content:
    "export async function POST(req) { const e = stripe.webhooks.constructEvent(await req.text(), sig, secret); return Response.json({}); }" }]);
  assert.ok(!has(r, /Webhook handler/));
});

test("CORS * with credentials is high; * alone medium; allow-list clean", () => {
  const creds = scan([{ path: "src/app/api/x/route.ts", content: "const cors = { origin: '*', credentials: true };\nexport async function GET() { const u = await auth(); }" }]);
  assert.ok(creds.findings.some((f) => f.severity === "high" && /CORS/.test(f.title)));
  const star = scan([{ path: "src/app/api/x/route.ts", content: "const cors = { origin: '*' };\nexport async function GET() { const u = await auth(); }" }]);
  assert.ok(star.findings.some((f) => f.severity === "medium" && /CORS/.test(f.title)));
  const ok = scan([{ path: "src/app/api/x/route.ts", content: "const cors = { origin: 'https://myapp.example' };\nexport async function GET() { const u = await auth(); }" }]);
  assert.ok(!has(ok, /CORS/));
});

test("upload without limits medium; with limits clean", () => {
  const bad = scan([{ path: "src/app/api/upload/route.ts", content:
    "export async function POST(req) { const u = await auth(); const fd = await req.formData(); const f = fd.get('file'); return Response.json({}); }" }]);
  assert.ok(bad.findings.some((f) => /upload/i.test(f.title)));
  const good = scan([{ path: "src/app/api/upload/route.ts", content:
    "const upload = multer({ limits: { fileSize: 5_000_000 }, fileFilter });\nexport async function POST(req) { const u = await auth(); }" }]);
  assert.ok(!has(good, /upload/i));
});

test("debug true and stack trace flagged", () => {
  const r = scan([
    { path: "config.js", content: "module.exports = { debug: true };" },
    { path: "src/app/api/x/route.ts", content: "export async function GET() { const u = await auth(); try {} catch (err) { return Response.json({ error: err.stack }); } }" },
  ]);
  assert.ok(has(r, /Debug mode/));
  assert.ok(has(r, /stack trace/));
});

test("next.config without headers is low; with headers clean", () => {
  const bad = scan([{ path: "next.config.js", content: "module.exports = {};" }]);
  assert.ok(bad.findings.some((f) => f.severity === "low" && /security headers/.test(f.title)));
  const good = scan([{ path: "next.config.js", content: "module.exports = { async headers() { return []; } };" }]);
  assert.ok(!has(good, /security headers/));
});

test("state-changing route without auth is medium; GET route is not", () => {
  const post = scan([{ path: "src/app/api/notes/route.ts", content: "export async function POST(req) { return Response.json({}); }" }]);
  assert.ok(post.findings.some((f) => f.severity === "medium" && /State-changing/.test(f.title)));
  const get = scan([{ path: "src/app/api/notes/route.ts", content: "export async function GET(req) { return Response.json({}); }" }]);
  assert.ok(!has(get, /State-changing/));
});

test("manual checks always present and stack-aware", () => {
  const r = scan(sampleProject("leaky"));
  const titles = r.manualChecks.map((m) => m.title).join(" | ");
  assert.match(titles, /IDOR/);
  assert.match(titles, /Spend caps/);
  assert.match(titles, /Firestore rules deployed/);
  const clean = scan([{ path: "README.md", content: "# hi" }]);
  assert.ok(clean.manualChecks.length >= 4);
  assert.doesNotMatch(clean.manualChecks.map((m) => m.title).join(), /Spend caps/);
});

test("findings carry file, line, why and fix; sorted by severity", () => {
  const r = scan(sampleProject("leaky"));
  for (const f of r.findings) {
    assert.ok(f.file && f.line >= 1 && f.why && f.fix);
  }
  assert.equal(r.findings[0].severity, "critical");
});

test("deterministic: same input, same output", () => {
  const a = JSON.stringify(scan(sampleProject("leaky")));
  const b = JSON.stringify(scan(sampleProject("leaky")));
  assert.equal(a, b);
});

test("formatReport includes verdict, evidence and manual checks", () => {
  const text = formatReport(scan(sampleProject("leaky")));
  assert.match(text, /NOT READY TO LAUNCH/);
  assert.match(text, /firestore\.rules:5/);
  assert.match(text, /Manual checks/);
});

function writeProject(files) {
  const dir = mkdtempSync(join(tmpdir(), "launch-check-"));
  for (const f of files) {
    const full = join(dir, f.path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, f.content);
  }
  return dir;
}

test("CLI: leaky project exits 1, clean exits 0", () => {
  const leakyDir = writeProject(sampleProject("leaky"));
  const bad = spawnSync("node", [cli, leakyDir], { encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /NOT READY TO LAUNCH/);
  const cleanDir = writeProject(sampleProject("clean"));
  const good = spawnSync("node", [cli, cleanDir], { encoding: "utf8" });
  assert.equal(good.status, 0);
  assert.match(good.stdout, /NO BLOCKERS FOUND/);
});

test("CLI: --json parses and --fail-on warning gates warnings", () => {
  const dir = writeProject([{ path: "src/app/api/notes/route.ts", content: "export async function POST(req) { return Response.json({}); }" }]);
  const json = JSON.parse(execFileSync("node", [cli, dir, "--json"], { encoding: "utf8" }));
  assert.equal(json.verdict, "READY WITH WARNINGS");
  const gated = spawnSync("node", [cli, dir, "--fail-on", "warning"], { encoding: "utf8" });
  assert.equal(gated.status, 1);
  const ungated = spawnSync("node", [cli, dir], { encoding: "utf8" });
  assert.equal(ungated.status, 0);
});

test("CLI: skips node_modules", () => {
  const dir = writeProject([
    { path: "node_modules/evil/index.js", content: `const k = "${fake("sk_live_", "abcdefghijklmnop")}";` },
    { path: "README.md", content: "# app" },
  ]);
  const r = spawnSync("node", [cli, dir], { encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /NO BLOCKERS FOUND/);
});

test("docs and tests quoting bad patterns are not flagged (secrets still are)", () => {
  const doc = scan([{ path: "README.md", content: "Never write `allow read, write: if true;` or NEXT_PUBLIC_API_SECRET=x" }]);
  assert.equal(doc.counts.critical, 0);
  const tst = scan([{ path: "test/rules.test.js", content: "const bad = 'allow read, write: if true;';" }]);
  assert.equal(tst.counts.critical, 0);
  const realKey = scan([{ path: "test/x.test.js", content: `const k = "${fake("sk_live_", "abcdefghijklmnop")}";` }]);
  assert.ok(realKey.counts.high + realKey.counts.critical > 0);
});

test('"use client" quoted mid-file is not a client directive', () => {
  const r = scan([{ path: "src/lib/tool.mjs", content:
    "const a = 1;\nconst b = 2;\nconst c = 3;\nconst d = 4;\nconst e = 5;\nconst sample = '\"use client\"; fetch(\"https://api.openai.com/v1\")';" }]);
  assert.ok(!has(r, /Paid AI\/API called directly from client/));
});
