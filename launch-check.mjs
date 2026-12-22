#!/usr/bin/env node
// Launch Check for AI-Built Apps — a deterministic, 100% local pre-launch
// scanner. No AI, no account, no network: the same project always gets the
// same verdict, and every finding carries file + line evidence.
//
// Usage:
//   node launch-check.mjs [project-dir] [--json] [--fail-on warning]
//
// Exit code: 1 when a critical finding exists (or any warning with
// --fail-on warning), 0 otherwise, 2 on usage errors.

// === LAUNCH CHECK CORE START ===
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const PLACEHOLDER = /^(your[-_ ]|xxx+|placeholder|example|changeme|replace|todo|<|\$\{|process\.env|import\.meta\.env|undefined|null|true|false)/i;

function isPlaceholderValue(v) {
  const t = String(v || "").trim().replace(/^["']|["']$/g, "");
  return t.length < 8 || PLACEHOLDER.test(t) || /example|placeholder|your[-_]/i.test(t);
}

// Redact anything that looks like a credential before it reaches a report.
function redact(line) {
  return String(line)
    .replace(/\b(sk|pk|rk|sbp|ghp|gho|xox[baprs]|AKIA)[-_A-Za-z0-9]{6,}/g, (m) => m.slice(0, 7) + "•••")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}(\.[A-Za-z0-9_-]+){0,2}/g, "eyJ•••")
    .replace(/(=\s*["']?)[A-Za-z0-9+/=_-]{16,}/g, "$1•••")
    .trim()
    .slice(0, 160);
}

// Strip //, /* */ and # comments while preserving line numbers, so
// commented-out code does not produce findings (secrets are still scanned
// in the raw text — a secret in a comment is still leaked).
function stripComments(content) {
  const out = [];
  let inBlock = false;
  for (const rawLine of String(content).split("\n")) {
    let line = rawLine;
    if (inBlock) {
      const end = line.indexOf("*/");
      if (end === -1) { out.push(""); continue; }
      line = line.slice(end + 2);
      inBlock = false;
    }
    const blockStart = line.indexOf("/*");
    if (blockStart !== -1 && line.indexOf("*/", blockStart) === -1) {
      inBlock = true;
      line = line.slice(0, blockStart);
    } else if (blockStart !== -1) {
      line = line.replace(/\/\*.*?\*\//g, "");
    }
    // Line comments, but not URLs (https://) — require start-or-space before //
    line = line.replace(/(^|\s)\/\/.*$/, "$1");
    out.push(line);
  }
  return out.join("\n");
}

function lineOf(content, index) {
  return String(content).slice(0, index).split("\n").length;
}
function lineText(content, lineNo) {
  return String(content).split("\n")[lineNo - 1] || "";
}

function normPath(p) {
  return String(p).replace(/\\/g, "/").replace(/^\.\//, "");
}

function isEnvFile(p) {
  const base = normPath(p).split("/").pop();
  return /^\.env(\..+)?$/.test(base) && !/\.(example|sample|template)$/.test(base);
}
function isEnvExample(p) {
  return /^\.env\.(example|sample|template)$/.test(normPath(p).split("/").pop());
}
function isApiRoute(p, content) {
  const path = normPath(p);
  return /(^|\/)(app|pages|src)\/.*\/api\//.test(path) ||
    /(^|\/)api\//.test(path) ||
    /(^|\/)route\.(ts|js|tsx|jsx|mjs)$/.test(path) ||
    /(^|\/)(server|backend|functions)\//.test(path) ||
    /\b(app|router|server)\.(get|post|put|patch|delete|use)\s*\(/.test(content || "");
}
function isDocOrTest(p) {
  const path = normPath(p);
  return /\.(md|txt|rst)$/i.test(path) ||
    /(^|\/)(test|tests|__tests__|spec|fixtures?)\//.test(path) ||
    /\.(test|spec)\.[a-z]+$/i.test(path);
}
function isClientFile(p, content) {
  const path = normPath(p);
  if (isDocOrTest(path)) return false;
  if (isApiRoute(path, content)) return false;
  // The directive only counts at the top of the file, where Next.js requires
  // it — a "use client" string quoted later (docs, samples) is not a directive.
  const head = String(content || "").split("\n").slice(0, 5).join("\n");
  if (/^\s*["']use client["']/m.test(head)) return true;
  if (/(^|\/)(components|public|client|frontend|views)\//.test(path)) return true;
  if (/\.(html|vue|svelte)$/.test(path)) return true;
  if (/\.(tsx|jsx)$/.test(path)) return true;
  if (/(^|\/)(app|pages|src)\//.test(path) && /\.(ts|js|mjs)$/.test(path) &&
      !/(^|\/)(lib|utils|server)\//.test(path)) return true;
  return false;
}

const SECRET_PATTERNS = [
  { re: /\bsk_live_[A-Za-z0-9]{10,}/, name: "Stripe live secret key" },
  { re: /\bsk_test_[A-Za-z0-9]{10,}/, name: "Stripe test secret key" },
  { re: /\bsk-(proj-)?[A-Za-z0-9_-]{20,}/, name: "OpenAI-style API key" },
  { re: /\bsk-ant-[A-Za-z0-9_-]{20,}/, name: "Anthropic API key" },
  { re: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/, name: "private key" },
  { re: /\bAKIA[A-Z0-9]{16}\b/, name: "AWS access key id" },
  { re: /\bghp_[A-Za-z0-9]{20,}/, name: "GitHub personal access token" },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/, name: "Slack token" },
  { re: /\bsbp_[A-Za-z0-9]{20,}/, name: "Supabase access token" },
  { re: /\bAIza[A-Za-z0-9_-]{20,}/, name: "Google API key" },
];

const PAID_API = /(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.replicate\.com|api\.stripe\.com|new\s+OpenAI\s*\(|new\s+Anthropic\s*\(|from\s+["']openai["']|from\s+["']@anthropic-ai\/sdk["']|require\(["']openai["']\))/;
const AUTH_HINT = /(getUser|getSession|auth\(\)|requireAuth|verifyToken|verifySession|currentUser|clerk|supabase\.auth|authorization|bearer|session|jwt|isAuthenticated|checkAuth|withAuth)/i;
const RATE_LIMIT_HINT = /(rateLimit|rate-limit|ratelimit|limiter|upstash|throttle|slowDown|too many requests|429)/i;
const WEBHOOK_SIG_HINT = /(constructEvent|verifySignature|verifyWebhook|svix|timingSafeEqual|webhook[_-]?secret|stripe-signature|x-hub-signature|x-signature|createHmac)/i;
const UPLOAD_HINT = /(multer|formidable|busboy|req\.files|formData\(\)|\.get\(["']file["']\)|upload\.single|upload\.array|type\s*=\s*["']file["'])/i;
const UPLOAD_LIMIT_HINT = /(limits\s*:|fileSize|maxSize|maxFileSize|fileFilter|mimetype|allowedTypes|content-type.*(image|pdf)|size\s*[<>]=?\s*\d)/i;

function scanProject(inputFiles) {
  const files = (inputFiles || []).map((f) => ({
    path: normPath(f.path),
    content: String(f.content ?? ""),
  }));
  const findings = [];
  const add = (severity, title, file, line, evidence, why, fix) =>
    findings.push({ severity, title, file, line: line || 1, evidence: redact(evidence || ""), why, fix });

  const gitignore = files.find((f) => normPath(f.path).split("/").pop() === ".gitignore");
  const gitignoreCoversEnv = !!gitignore && /^\s*\.env(\*|\.local|\.\*)?\s*$/m.test(gitignore.content);
  let sawPaidApi = false;
  let sawSupabase = false;
  let sawFirebase = false;
  let sawWebhook = false;

  for (const file of files) {
    const { path, content } = file;
    const code = stripComments(content);
    const client = isClientFile(path, content);
    const docOrTest = isDocOrTest(path);
    const api = isApiRoute(path, content);
    if (/supabase/i.test(content) || /supabase/i.test(path)) sawSupabase = true;
    if (/firebase|firestore/i.test(content) || /firestore\.rules|firebase\.json/.test(path)) sawFirebase = true;
    if (PAID_API.test(code)) sawPaidApi = true;

    // 1. Hardcoded secrets anywhere; critical in client code / public env.
    for (const { re, name } of SECRET_PATTERNS) {
      const m = content.match(re);
      if (!m) continue;
      const line = lineOf(content, m.index);
      if (isEnvExample(path)) continue;
      add(client ? "critical" : "high",
        `${name} hardcoded${client ? " in client code" : ""}`,
        path, line, lineText(content, line),
        client
          ? "Anything shipped to the browser is public. Anyone can copy this key and spend your money or read your data."
          : "A key in source code ends up in git history forever, even after you delete the line.",
        "Move it to a server-only environment variable, rotate the key (it must be treated as leaked), and read it with process.env on the server only.");
    }

    // Public env vars (NEXT_PUBLIC_/VITE_/REACT_APP_) holding secret-sounding names.
    for (const m of (isDocOrTest(path) ? [] : content.matchAll(/\b(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)([A-Z0-9_]+)\s*[:=]\s*["']?([^\s"']*)/g))) {
      const varName = m[1] + m[2];
      const line = lineOf(content, m.index);
      if (/(SERVICE_ROLE|SECRET|PRIVATE|PASSWORD|ADMIN)/.test(m[2]) && !isPlaceholderValue(m[3] || "x".repeat(9))) {
        add("critical", `Secret exposed through public env var ${varName}`, path, line,
          lineText(content, line),
          "Public env vars are inlined into the browser bundle. A service-role/secret key there bypasses your database rules completely.",
          `Rename it without the ${m[1]} prefix, use it only in server code, and rotate it — the old value is public.`);
      } else if (/(ANON|PUBLISHABLE)/.test(m[2])) {
        add("info", `Publishable key in ${varName} (expected)`, path, line,
          lineText(content, line),
          "Anon/publishable keys are designed to be public — they are only safe if your database rules (RLS / Firestore rules) actually restrict access.",
          "No change needed here. Verify the rules in the manual checks below.");
      }
    }
    // service_role referenced from client code at all.
    if (client && /(process\.env|import\.meta\.env)\.[A-Z0-9_]*SERVICE_ROLE/.test(code)) {
      const idx = code.search(/SERVICE_ROLE/);
      const line = lineOf(code, idx);
      if (!findings.some((f) => f.file === path && f.line === line && f.severity === "critical")) {
        add("critical", "Supabase service_role key referenced in client code", path, line,
          lineText(content, line),
          "The service_role key bypasses Row Level Security. In the browser it hands every visitor full database access.",
          "Use the anon key in the browser with RLS policies; keep service_role in server-only code.");
      }
    }
    // Publishable Stripe key: info, not a blocker.
    const pk = content.match(/\bpk_(live|test)_[A-Za-z0-9]{10,}/);
    if (pk && !isEnvExample(path)) {
      const line = lineOf(content, pk.index);
      add("info", "Stripe publishable key present (expected)", path, line,
        lineText(content, line),
        "Publishable keys are meant for the browser. Only sk_ secret keys must stay server-side.",
        "No change needed, as long as no sk_ key ships with it.");
    }

    // 2. .env files.
    if (isEnvFile(path)) {
      if (!gitignore) {
        add("critical", ".env file present and no .gitignore found", path, 1, path,
          "One `git add .` commits every secret in this file to history permanently.",
          "Add a .gitignore containing `.env*` and `!.env.example`, then check `git status` before committing.");
      } else if (!gitignoreCoversEnv) {
        add("high", ".env file not covered by .gitignore", path, 1, path,
          "Your .gitignore exists but does not ignore .env files, so secrets can still be committed by accident.",
          "Add `.env*` and `!.env.example` to .gitignore.");
      } else {
        add("low", ".env file present (ignored by .gitignore)", path, 1, path,
          "This is normal for local development, but confirm it was never committed before the ignore rule existed.",
          "Run `git log --all -- .env` — if it ever appears, rotate every value in it.");
      }
    }

    // 3. Wide-open database rules.
    if (!docOrTest && (/firestore\.rules|storage\.rules/.test(path) || /allow\s+(read|write|read\s*,\s*write)/.test(code))) {
      for (const m of code.matchAll(/allow\s+[^:;]+(?::\s*if\s+([^;]+))?;/g)) {
        const cond = (m[1] || "").trim();
        if (cond === "" || cond === "true") {
          const line = lineOf(code, m.index);
          add("critical", "Firestore/Storage rule allows anyone", path, line,
            lineText(content, line),
            "`allow read, write: if true` means the whole internet can read, change and delete your data — no login needed.",
            "Require auth and ownership, e.g. `allow read, write: if request.auth != null && request.auth.uid == resource.data.ownerId;`");
        }
      }
    }
    if (!docOrTest && /disable\s+row\s+level\s+security/i.test(code)) {
      const idx = code.search(/disable\s+row\s+level\s+security/i);
      const line = lineOf(code, idx);
      add("critical", "Row Level Security disabled", path, line, lineText(content, line),
        "With RLS off, the public anon key can read and write every row in the table.",
        "Enable RLS and add policies scoped to auth.uid().");
    }
    for (const m of (docOrTest ? [] : code.matchAll(/create\s+policy[^;]+;/gi))) {
      if (/using\s*\(\s*true\s*\)/i.test(m[0]) || /with\s+check\s*\(\s*true\s*\)/i.test(m[0])) {
        const line = lineOf(code, m.index);
        add("high", "RLS policy allows every row (using (true))", path, line,
          lineText(content, line),
          "A policy of `using (true)` is RLS in name only — every signed-in (or anonymous) user sees all rows.",
          "Scope it, e.g. `using (auth.uid() = user_id)`, unless the data is genuinely public read-only.");
      }
    }
    if (!docOrTest && /\.sql$/i.test(path)) {
      for (const m of code.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?["']?(\w+)["']?/gi)) {
        const table = m[1];
        const rls = new RegExp(`alter\\s+table\\s+(?:public\\.)?["']?${table}["']?\\s+enable\\s+row\\s+level\\s+security`, "i");
        if (!rls.test(code)) {
          const line = lineOf(code, m.index);
          add("high", `Table "${table}" created without enabling RLS in this migration`, path, line,
            lineText(content, line),
            "Supabase tables without RLS are readable/writable through the public anon key.",
            `Add: alter table public.${table} enable row level security; plus policies for who may read/write.`);
        }
      }
    }

    // 4. Paid APIs: from client = critical; unguarded API route = high/medium.
    if (!docOrTest && PAID_API.test(code) && client) {
      const idx = code.search(PAID_API);
      const line = lineOf(code, idx);
      add("critical", "Paid AI/API called directly from client code", path, line,
        lineText(content, line),
        "Browser calls expose the API key and let anyone run up your bill with your key.",
        "Move the call behind your own API route that checks auth and rate-limits, and keep the key server-only.");
    } else if (!docOrTest && PAID_API.test(code) && api) {
      const hasAuth = AUTH_HINT.test(code);
      const hasLimit = RATE_LIMIT_HINT.test(code);
      const idx = code.search(PAID_API);
      const line = lineOf(code, idx);
      if (!hasAuth && !hasLimit) {
        add("high", "Paid API route with no auth check and no rate limit", path, line,
          lineText(content, line),
          "Anyone who finds this URL can call it in a loop and spend your API budget — the classic AI-app launch bill.",
          "Check the user session at the top of the handler and add a per-user/IP rate limit before calling the paid API.");
      } else if (!hasAuth || !hasLimit) {
        add("medium", `Paid API route missing ${!hasAuth ? "an auth check" : "a rate limit"}`, path, line,
          lineText(content, line),
          !hasAuth
            ? "Without auth, strangers can use your paid API quota."
            : "Without a rate limit, one user (or bot) can drain your budget quickly.",
          !hasAuth ? "Verify the session before the paid call." : "Add a per-user/IP rate limit (e.g. Upstash Ratelimit) before the paid call.");
      }
    }

    // State-changing API route with no auth hint at all.
    if (!docOrTest && api && !PAID_API.test(code) && !/webhook/i.test(path)) {
      const mutating = /export\s+(async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b/.test(code) ||
        /\b(app|router)\.(post|put|patch|delete)\s*\(/.test(code);
      if (mutating && !AUTH_HINT.test(code)) {
        const idx = code.search(/export\s+(async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b|\b(app|router)\.(post|put|patch|delete)\s*\(/);
        const line = lineOf(code, idx);
        add("medium", "State-changing API route with no auth check found", path, line,
          lineText(content, line),
          "If this route changes data, anyone who knows the URL may be able to call it. (Ignore if it is intentionally public.)",
          "Verify the session/user at the top of the handler, or document why it is public.");
      }
    }

    // 5. Webhooks without signature verification.
    if (!docOrTest && (/webhook/i.test(path) || /webhook/i.test(code.slice(0, 2000)) && api)) {
      sawWebhook = true;
      if (!WEBHOOK_SIG_HINT.test(code)) {
        add("high", "Webhook handler with no signature verification", path, 1,
          lineText(content, 1),
          "Without verifying the signature, anyone can POST fake events (e.g. 'payment succeeded') and your app will believe them.",
          "Verify with the provider's SDK (e.g. stripe.webhooks.constructEvent with your webhook secret) before trusting the body.");
      }
    }

    // 6. Debug / verbose errors / permissive CORS.
    for (const m of (docOrTest ? [] : code.matchAll(/\b(DEBUG|debug)\s*[:=]\s*true\b/g))) {
      if (/test|spec|example/i.test(path)) continue;
      const line = lineOf(code, m.index);
      add("medium", "Debug mode switched on in config", path, line, lineText(content, line),
        "Debug mode in production can leak stack traces, settings and internal paths to visitors.",
        "Drive it from an environment variable that is off in production.");
    }
    for (const m of (docOrTest ? [] : code.matchAll(/(err|error|e)\.stack/g))) {
      if (!api && !/server|route/i.test(path)) continue;
      const line = lineOf(code, m.index);
      add("medium", "Error stack trace referenced in server response path", path, line,
        lineText(content, line),
        "Returning stack traces tells attackers your file layout, library versions and query shapes.",
        "Log the stack server-side; return a generic error message to the client.");
      break;
    }
    if (!docOrTest && (/origin\s*[:=]\s*["']\*["']/.test(code) || /Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']/.test(code))) {
      const idx = code.search(/origin\s*[:=]\s*["']\*["']|Access-Control-Allow-Origin/);
      const line = lineOf(code, idx);
      const withCreds = /credentials\s*[:=]\s*true/.test(code);
      add(withCreds ? "high" : "medium",
        withCreds ? "CORS allows any origin with credentialed requests" : "CORS allows any origin (*)",
        path, line, lineText(content, line),
        withCreds
          ? "Any website can make credentialed requests as your logged-in users."
          : "Any website can call this API from a visitor's browser; fine for truly public data, risky otherwise.",
        "Allow-list your own domain(s) instead of *.");
    }

    // 7. Uploads without limits.
    if (!docOrTest && UPLOAD_HINT.test(code) && (api || /server|route|upload/i.test(path))) {
      if (!UPLOAD_LIMIT_HINT.test(code)) {
        const idx = code.search(UPLOAD_HINT);
        const line = lineOf(code, idx);
        add("medium", "File upload handler with no type/size limit found", path, line,
          lineText(content, line),
          "Unlimited uploads let strangers fill your storage or drop executable/oversized files.",
          "Set a max file size and an allow-list of types (check mimetype server-side), and store outside the web root.");
      }
    }

    // 8. Security headers, only where config makes it checkable.
    if (/(^|\/)next\.config\.(js|ts|mjs)$/.test(path) && !/headers\s*\(|Content-Security-Policy|X-Frame-Options/.test(code)) {
      add("low", "next.config has no security headers", path, 1, lineText(content, 1),
        "Without headers like X-Frame-Options / CSP, your app is easier to frame (clickjacking) and inject into.",
        "Add an async headers() block returning X-Frame-Options: DENY, X-Content-Type-Options: nosniff and a Content-Security-Policy.");
    }
    if (/(^|\/)(vercel\.json|netlify\.toml)$/.test(path) && !/Content-Security-Policy|X-Frame-Options/i.test(content)) {
      add("low", `${path.split("/").pop()} sets no security headers`, path, 1, lineText(content, 1),
        "Your hosting config is where security headers would live, and none are set.",
        "Add X-Frame-Options, X-Content-Type-Options and a Content-Security-Policy header.");
    }
  }

  findings.sort((a, b) =>
    SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
    a.file.localeCompare(b.file) || a.line - b.line);

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  const verdict = counts.critical > 0 ? "NOT READY TO LAUNCH"
    : counts.high + counts.medium > 0 ? "READY WITH WARNINGS"
    : "NO BLOCKERS FOUND";

  // What static analysis cannot prove — never marked as passed.
  const manualChecks = [
    { title: "Auth on every route", steps: "Log out, then call each API route directly (curl / browser). Anything that returns private data or changes state while logged out is a blocker." },
    { title: "IDOR / ownership", steps: "Create two accounts A and B. As B, request A's record ids (change the id in the URL/API). You must get 403/404, never A's data." },
    { title: "Production env vars", steps: "In your host's dashboard, confirm server secrets exist there (not in the repo) and no NEXT_PUBLIC_/VITE_ var holds a secret value." },
  ];
  if (sawSupabase) manualChecks.push({
    title: "RLS actually enabled in the live database",
    steps: "Supabase dashboard → Table Editor: every table should show RLS enabled with policies. Migrations in the repo do not prove the live DB matches.",
  });
  if (sawFirebase) manualChecks.push({
    title: "Firestore rules deployed, not just written",
    steps: "Firebase console → Firestore → Rules: confirm the deployed rules are the locked-down ones, then test with the Rules Playground as an unauthenticated user.",
  });
  if (sawPaidApi) manualChecks.push({
    title: "Spend caps on paid APIs",
    steps: "In each provider dashboard (OpenAI/Anthropic/etc.) set a hard monthly spend limit and a usage alert. A rate limit slows abuse; a spend cap stops the bill.",
  });
  if (sawWebhook) manualChecks.push({
    title: "Webhook secret set in production",
    steps: "Confirm the webhook signing secret in your host matches the provider dashboard, and send a test event — a forged POST without a valid signature must be rejected.",
  });
  manualChecks.push(
    { title: "Backups & recovery", steps: "Confirm automatic database backups are on, and that you know how to restore one. Test restores beat hopeful ones." },
    { title: "Error monitoring", steps: "Trigger an error in production and confirm you (not the user) see the details somewhere — Sentry or host logs." },
  );

  return { verdict, counts, findings, manualChecks, filesScanned: files.length };
}

// --- Built-in samples (fake values assembled at runtime, never real keys) ---
function sampleProject(kind) {
  const fake = (a, b) => a + b;
  if (kind === "leaky") {
    return [
      { path: ".env.local", content: [
        "NEXT_PUBLIC_SUPABASE_URL=https://demo.supabase.co",
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=" + fake("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".fakefakefake.fake"),
        "",
      ].join("\n") },
      { path: "src/components/Chat.tsx", content: [
        '"use client";',
        "export async function ask(prompt: string) {",
        '  const res = await fetch("https://api.openai.com/v1/chat/completions", {',
        '    method: "POST",',
        '    headers: { Authorization: "Bearer " + "' + fake("sk-", "proj-fakefakefakefakefakefake") + '" },',
        "    body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: prompt }] }),",
        "  });",
        "  return res.json();",
        "}",
      ].join("\n") },
      { path: "firestore.rules", content: [
        "rules_version = '2';",
        "service cloud.firestore {",
        "  match /databases/{database}/documents {",
        "    match /{document=**} {",
        "      allow read, write: if true;",
        "    }",
        "  }",
        "}",
      ].join("\n") },
      { path: "src/app/api/generate/route.ts", content: [
        'import OpenAI from "openai";',
        "const openai = new OpenAI();",
        "export async function POST(req: Request) {",
        "  const { prompt } = await req.json();",
        "  const out = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: prompt }] });",
        "  return Response.json(out);",
        "}",
      ].join("\n") },
      { path: "src/app/api/webhook/route.ts", content: [
        "export async function POST(req: Request) {",
        "  const event = await req.json();",
        "  if (event.type === 'checkout.session.completed') {",
        "    // mark the order as paid",
        "  }",
        "  return Response.json({ received: true });",
        "}",
      ].join("\n") },
      { path: "next.config.js", content: "/** @type {import('next').NextConfig} */\nmodule.exports = {};\n" },
    ];
  }
  return [
    { path: ".gitignore", content: "node_modules\n.env*\n!.env.example\n" },
    { path: ".env.example", content: "NEXT_PUBLIC_SUPABASE_ANON_KEY=your-anon-key\nOPENAI_API_KEY=your-openai-key\n" },
    { path: "src/components/Chat.tsx", content: [
        '"use client";',
        "export async function ask(prompt: string) {",
        '  const res = await fetch("/api/generate", { method: "POST", body: JSON.stringify({ prompt }) });',
        "  return res.json();",
        "}",
      ].join("\n") },
    { path: "src/app/api/generate/route.ts", content: [
        'import OpenAI from "openai";',
        'import { createClient } from "@/lib/supabase-server";',
        'import { ratelimit } from "@/lib/ratelimit";',
        "const openai = new OpenAI();",
        "export async function POST(req: Request) {",
        "  const supabase = createClient();",
        "  const { data: { user } } = await supabase.auth.getUser();",
        "  if (!user) return Response.json({ error: 'unauthorized' }, { status: 401 });",
        "  const { success } = await ratelimit.limit(user.id);",
        "  if (!success) return Response.json({ error: 'too many requests' }, { status: 429 });",
        "  const { prompt } = await req.json();",
        "  const out = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: prompt }] });",
        "  return Response.json(out);",
        "}",
      ].join("\n") },
    { path: "src/app/api/webhook/route.ts", content: [
        'import Stripe from "stripe";',
        "const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);",
        "export async function POST(req: Request) {",
        "  const body = await req.text();",
        "  const event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);",
        "  return Response.json({ received: true, type: event.type });",
        "}",
      ].join("\n") },
    { path: "supabase/migrations/001_init.sql", content: [
        "create table public.notes (id uuid primary key, user_id uuid, body text);",
        "alter table public.notes enable row level security;",
        "create policy \"own notes\" on public.notes using (auth.uid() = user_id);",
      ].join("\n") },
    { path: "firestore.rules", content: [
        "rules_version = '2';",
        "service cloud.firestore {",
        "  match /databases/{database}/documents {",
        "    match /notes/{id} {",
        "      allow read, write: if request.auth != null && request.auth.uid == resource.data.ownerId;",
        "    }",
        "  }",
        "}",
      ].join("\n") },
    { path: "next.config.js", content: [
        "module.exports = {",
        "  async headers() {",
        "    return [{ source: '/(.*)', headers: [",
        "      { key: 'X-Frame-Options', value: 'DENY' },",
        "      { key: 'Content-Security-Policy', value: \"default-src 'self'\" },",
        "    ]}];",
        "  },",
        "};",
      ].join("\n") },
  ];
}

function formatReport(result) {
  const lines = [];
  lines.push(`Launch Check — ${result.verdict}`);
  lines.push(`Files scanned: ${result.filesScanned} · critical ${result.counts.critical} · high ${result.counts.high} · medium ${result.counts.medium} · low ${result.counts.low} · info ${result.counts.info}`);
  lines.push("");
  if (result.findings.length === 0) lines.push("No findings from static checks. (That is not a promise the app is secure — see manual checks.)");
  for (const f of result.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`  ${f.file}:${f.line}  ${f.evidence}`);
    lines.push(`  Why: ${f.why}`);
    lines.push(`  Fix: ${f.fix}`);
    lines.push("");
  }
  lines.push("Manual checks (static analysis cannot prove these — never auto-passed):");
  for (const m of result.manualChecks) lines.push(`  • ${m.title}: ${m.steps}`);
  return lines.join("\n");
}
// === LAUNCH CHECK CORE END ===

export { scanProject, sampleProject, formatReport, redact, stripComments };

// --- CLI (Node only; the browser demo uses the core above) ---
const isNodeMain = typeof process !== "undefined" && process.argv?.[1] &&
  import.meta.url === new URL(`file://${process.argv[1]}`).href;

if (isNodeMain) {
  const { readdirSync, readFileSync, statSync } = await import("node:fs");
  const { join, relative } = await import("node:path");
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const failOnWarning = args.includes("--fail-on") && args[args.indexOf("--fail-on") + 1] === "warning";
  const dir = args.find((a) => !a.startsWith("--") && a !== "warning") || ".";
  const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "out", "coverage", "vendor"]);
  const SKIP_EXT = /\.(png|jpe?g|gif|webp|ico|svg|mp4|mp3|wav|zip|gz|tar|pdf|woff2?|ttf|eot|lock)$/i;
  const files = [];
  const walk = (d) => {
    let entries;
    try { entries = readdirSync(d, { withFileTypes: true }); }
    catch { console.error(`Cannot read directory: ${d}`); process.exit(2); }
    for (const e of entries) {
      const full = join(d, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(full); continue; }
      if (SKIP_EXT.test(e.name)) continue;
      try {
        if (statSync(full).size > 512 * 1024) continue;
        files.push({ path: relative(dir, full) || e.name, content: readFileSync(full, "utf8") });
      } catch { /* unreadable/binary — skip */ }
    }
  };
  walk(dir);
  const result = scanProject(files);
  console.log(json ? JSON.stringify(result, null, 2) : formatReport(result));
  const warnings = result.counts.high + result.counts.medium;
  process.exit(result.counts.critical > 0 || (failOnWarning && warnings > 0) ? 1 : 0);
}
