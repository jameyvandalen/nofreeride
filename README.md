# nofreeride

Local static checker for Next.js (App Router), Stripe, Supabase, and AI SDK apps. It checks your code for fulfillment, pricing, credit, billing-ID, and webhook mistakes that let users get paid plans or API credits for free.

It runs locally with no account, no API key, no telemetry, and no network calls. The only runtime dependency is `typescript`, and there are no install scripts.

## Quick start

```bash
npx nofreeride
npx nofreeride apps/web   # for monorepos, point at the Next.js app folder
npx nofreeride rules
npx nofreeride --help
```

To try it without scanning your own project, run it on the sample snippets in this repo:

```bash
npx nofreeride ./examples/vulnerable-app
```

Example output (trimmed):

```text
nofreeride (local money-logic check)
Detected: Next.js, Stripe, Supabase, Vercel AI SDK, Resend

✖ CRITICAL  Stripe webhook secret may be empty when verifying
  Rule: stripe/webhook-secret-optional
  File: app/api/webhooks/stripe/route.ts:10:58
  Risk: An unset or empty env var can silently skip verification or allow forged empty-secret signatures (empty-secret guard was only added in `stripe-node` 22.6.2).
  Fix:  Check `if (!secret)` and fail closed (throw or return HTTP `500`) before calling `constructEvent(...)`.

✖ HIGH  Stripe webhook increments credits or inserts rows without dedup key
  Rule: stripe/webhook-duplicate-risk
  File: app/api/webhooks/stripe/route.ts:14:11
  Risk: Stripe retries webhooks on timeouts/errors; unkeyed inserts or increments can apply the same payment more than once.
  Fix:  Record `event.id` (or Checkout `session.id`) with a `UNIQUE` constraint and skip processing when already seen, returning `200 OK`.
```

Every run also prints a paid API route inventory, any suppressed findings (with rule and file:line), what was scanned, and what was not scanned. A run with `0 findings` does not mean an app is secure.

## What it checks (v1, 14 rules)

- **Stripe webhooks and fulfillment:** missing or bypassed signature checks on route entrypoints, `req.json()` before `constructEvent`, unguarded empty webhook secrets, unkeyed inserts or credit increments without `event.id`/session deduplication, fulfilling `checkout.session.completed` without checking `payment_status`, and granting access from success-page URL params without retrieving the session from Stripe and checking `payment_status`.
- **Pricing, billing IDs, and credits:** client-supplied checkout/credit amounts (including cart `.map(...)` / `.reduce(...)` / `for...of` totals, exempting admin-guarded handlers), client-supplied `customerId` or `userId` (exempting admin-guarded handlers and explicit server-side or DB ownership checks), non-atomic credit balance checks and deductions, and database credit/plan updates or credit RPCs inside `"use client"` files.
- **Paid APIs and keys:** paid AI/email routes with no verified auth or signature check (follows same-file, barrel, and one-hop imported auth helpers plus `tsconfig.json` `paths`; accepts Clerk, Auth.js, Supabase `getUser()`/`getClaims()`, Auth0, and NextAuth; rejects bare Supabase `getSession()`; exempts fixed-recipient contact forms; downgrades unrecognized auth-like helpers to `medium`), client-chosen AI models without a model allowlist, anonymous open email relays, and `NEXT_PUBLIC_` secrets or full-length literal provider keys (including Supabase `sb_secret_` and OpenAI `sk-svcacct-`) hardcoded in source code.

Full rule details and safe patterns are in [RULES.md](./RULES.md). Design notes are in [DESIGN.md](./DESIGN.md).

## Real-world testing notes

Before `v0.1.0`, we tested `nofreeride` locally against a small set of public Next.js + Stripe + Supabase + AI repositories (roughly 1,000+ JS/TS files total) to shake out false positives and missed patterns. That sample is still small, so treat it as an initial sanity check rather than a formal benchmark.

To avoid naming and shaming maintainers, we do not list specific third-party repositories with findings here. Clean reference templates that produced 0 findings on the current build:
- `vercel/chatbot` (`a8989b5` - 156 files, 23 handlers)
- `mickasmt/next-saas-stripe-starter` (`c6df229` - 168 files, 6 handlers)
- `KolbySisk/next-supabase-stripe-starter` (`9839fd4` - 57 files, 7 handlers)

## Known limits

Static checks cannot inspect Supabase RLS policies, WAF or CDN rate limits, provider dashboard settings, cross-tenant org membership logic, or deep multi-hop helper chains beyond direct imports and barrels. Legacy `openai` v3 (`createChatCompletion`) and Next.js Pages Router (`pages/api/**`) are not covered in v1. If a Next.js repo has 0 App Router handlers or Server Actions, `nofreeride` prints an explicit warning.

## CI usage (GitHub Actions)

Pin the package version in CI:

```yaml
name: nofreeride
on: [pull_request]

jobs:
  billing-checks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: actions/setup-node@v6
        with:
          node-version: 22
      - run: npx nofreeride@0.1.0 --format md
```

Output formats: `--format terminal` (default), `--format md`, `--format json`.
Fail threshold: `--fail-on high` (default), `critical`, `medium`, or `none`.

## Suppressing findings

Suppressed findings do not fail CI, and every suppressed rule and `file:line` is listed in the report output so ignore comments remain visible in reviews and CI logs.

```ts
// nofreeride-ignore api/paid-route-no-auth -- public form protected by Turnstile
```

File-level ignore (supports both `/* ... */` and `// ...`):

```ts
/* nofreeride-ignore-file stripe/webhook-duplicate-risk */
```

## Roadmap

- Express, Fastify, and Hono pack
- Python (FastAPI, Flask) pack via `tree-sitter`
- LemonSqueezy, Paddle, Twilio, and SendGrid packs
- Optional BYO-LLM plain-English explainer (only after threat modeling prompt injection, redaction limits, and untrusted config URLs)

If you hit a false positive or want another stack pack, open an issue.

## Security

To report a security vulnerability in `nofreeride` itself, see [SECURITY.md](./SECURITY.md).

## License

[Apache-2.0](./LICENSE) © 2026 jameyvandalen
