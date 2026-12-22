# Sample projects

The scanner ships with two built-in samples (used by the demo and the tests).
All key-like values in them are fake and assembled at runtime — there are no
real credentials anywhere in this repo.

## Leaky sample → `NOT READY TO LAUNCH`

A typical first AI-built app:

- `.env.local` holds `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` — the database
  master key, shipped to every browser — and there is no `.gitignore`.
- `src/components/Chat.tsx` calls the OpenAI API directly from the browser
  with a hardcoded key.
- `firestore.rules` says `allow read, write: if true;` — anyone can read,
  change and delete all data.
- `src/app/api/generate/route.ts` calls a paid API with no auth check and
  no rate limit — anyone can drain the budget.
- `src/app/api/webhook/route.ts` trusts webhook bodies without verifying
  the signature — fake "payment succeeded" events would be believed.
- `next.config.js` sets no security headers.

Expected: 5 critical, 2 high, 1 low.

## Clean sample → `NO BLOCKERS FOUND`

The same app after the fixes: `.env*` ignored, anon key only in the browser,
paid call behind an authenticated + rate-limited API route, webhook signature
verified with `constructEvent`, RLS enabled with an ownership policy,
Firestore rules requiring auth + ownership, security headers in
`next.config.js`.

Expected: 0 critical/high/medium, 1 info (the publishable anon key, which is
supposed to be public). The manual checks still apply — "no blockers found"
is not a promise the app is secure.
