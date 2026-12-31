<img src="https://raw.githubusercontent.com/jameyvandalen/nofreeride/main/.github/assets/banner.png" width="100%" alt="Pixel art of an Amsterdam tram stop. A ticket inspector rejects a passenger whose ticket says 0.01 euro, while another waits with a cardboard sign saying ?paid=true. The tram's sign reads: 402, No Free Ride.">

# nofreeride

[![npm version](https://img.shields.io/npm/v/nofreeride)](https://www.npmjs.com/package/nofreeride)
[![CI](https://github.com/jameyvandalen/nofreeride/actions/workflows/ci.yml/badge.svg)](https://github.com/jameyvandalen/nofreeride/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

**Finds the bugs that let users get your paid plans or API credits for free.**

A local static checker for Next.js (App Router), Stripe, Supabase and AI SDK apps. It catches fulfillment, pricing, credit, billing-ID and webhook bugs.

It runs locally with no account, no API key, no telemetry and no network calls. The only runtime dependency is `typescript`, and there are no install scripts.

## Quick start

Run it in your Next.js project:

```bash
npx nofreeride
```

```bash
npx nofreeride apps/web   # for monorepos, point at the Next.js app folder
npx nofreeride rules      # list all rules
npx nofreeride --help
```

Every run sorts findings by severity (`critical` to `info`) and prints a summary line, a paid API route inventory, any suppressed findings (with rule and `file:line`), files that parsed with syntax errors, what was scanned and what was not scanned. A run with `0 findings` does not mean an app is secure.

## Example

This checkout route lets the buyer choose the price (shortened):

```ts
// app/api/checkout/route.ts
const { amount } = await req.json();

const session = await stripe.checkout.sessions.create({
  mode: "payment",
  line_items: [{
    price_data: { unit_amount: amount * 100, /* ... */ },
    quantity: 1,
  }],
  // ...
});
```

Anyone can edit `amount` in DevTools or `curl` to buy credits for pennies. Running `npx nofreeride ./examples/vulnerable-app` reports it like this (output trimmed):

```text
nofreeride (local money-logic check)
Detected: Next.js, Stripe, Supabase, Vercel AI SDK, Resend

Found 12 issues: 9 critical, 3 high

✖ CRITICAL  Checkout or credit amount comes from client input
  Rule: billing/price-from-client
  File: app/api/checkout/route.ts:16:11
  Risk: Client-controlled pricing or credit quantities can be edited in DevTools or `curl` before reaching your server.
  Fix:  Accept only an opaque plan identifier (or server-allowlisted `priceId`) and compute prices, discounts, and credit grants strictly on the server.
```

The full route and more vulnerable code are in [examples/vulnerable-app](./examples/vulnerable-app).

## What it checks (v1, 15 rules)

| Area | What it catches |
| --- | --- |
| **Stripe webhooks and fulfillment** | Unverified routes, `req.json()` before `constructEvent`, empty webhook secrets, missing `event.id` or session deduplication, fulfilling without checking `payment_status`, granting access from success-page URL params |
| **Pricing, billing IDs and credits** | Client supplied checkout or credit amounts (including `{ increment: body.credits }`), client-supplied `customerId` or `userId`, plans or tiers taken from the request, non-atomic credit check-and-subtract logic, credit, plan or `is_premium` writes in `"use client"` files |
| **Paid APIs and exposed keys** | Paid AI (including image and speech) or email routes without verified auth or signature checks, client-chosen AI models without an allowlist, open email relays, `NEXT_PUBLIC_` or hardcoded secret keys |

Full rule details, safe patterns and exemptions are in [RULES.md](./RULES.md). Design notes are in [DESIGN.md](./DESIGN.md).

## Real-world testing notes

On `v0.2.0`, I scanned 32 public Next.js + Stripe + Supabase + AI repositories locally (read-only clones, no dependencies installed, no repo code executed). Five had no App Router handlers and were excluded. Across the remaining **27 App Router repos** (3,901 JS/TS files, 344 handlers and Server Actions, 0 skipped, 0 parsed with syntax errors), 11 reported 0 findings and 59 total findings came back:

| Category | Findings | Notes |
| --- | ---: | --- |
| Real bugs | 16 | Across 6 repos (13 caller-triggerable, 3 missing webhook dedup, reported privately, unfixed repos are not named) |
| Demo-only SDK examples | 21 | 4 open email relays, 17 unauthenticated demo routes |
| Latent (card-only) | 10 | Across 9 repos; lowered to `medium` when all checkouts restrict `payment_method_types: ["card"]` |
| Schema / retry error | 6 | Across 6 repos (no duplicate grants) |
| Subtle replay risk | 1 | Unsigned query parameter on a signed webhook |
| False positives | 5 | Single-repo FPs across 5 of these 27 repos (0 repeat FPs after `v0.1.2` was tuned on them) |

Excluding the 21 demo only SDK example routes, 16 of the remaining 38 findings were real bugs. Because `v0.1.2` and `v0.2.0` were tuned on these same 27 repos, the unseen repo run below measures first-run behavior out of sample.

Clean reference templates with 0 findings on `v0.3.1`: `vercel/chatbot` (`a8989b5`), `nextjs/saas-starter` (`6e33e58`), and `KolbySisk/next-supabase-stripe-starter` (`9839fd4`).

### Unseen repos (first run on published `v0.2.0`)

After releasing `v0.2.0` I scanned 15 additional public Next.js App Router repos (including 6 using Drizzle, with no overlap in repos or authors) using published `npx nofreeride@0.2.0` (read-only shallow clones, no dependencies installed, no repo code executed). Across 3,264 JS/TS files and 414 handlers and Server Actions (0 skipped, 0 parsed with syntax errors), 6 reported 0 findings and 25 total findings came back. All 25 findings were checked by hand at the scanned commits and recorded before making any rule changes:

| Category | Findings | Notes |
| --- | ---: | --- |
| Real bugs | 7 | 6 different bugs across 3 repos (1 unused `billingPortal` IDOR, 2 `fulfill-unpaid-order` with delayed methods allowed, 1 unauth AI Server Action reported twice, 1 spoofable origin check on an email route, 1 empty secret fallback on `stripe` `< 22.6.2`. Reported privately, unfixed repos are not named) |
| Non-atomic check-before-create | 1 | Lookup before `.create()` without an atomic key |
| Public docs/demo AI chat route | 1 | Unauthenticated `streamText` in a docs app (`proxy.ts` does no auth) |
| Latent (card-only) | 4 | Across 4 repos, lowered to `medium` when all checkouts restrict `payment_method_types: ["card"]` |
| Transactional / auth / newsletter emails | 7 | Across 3 repos, intentionally unauthenticated (need rate limiting or CAPTCHA rather than login) |
| False positives on safe code or tests | 5 | Across 4 repos (`stripe.parseEventNotification`, a Standard Webhooks test vector in a `.test.ts` file, `error instanceof Error` catch narrowing, a subscription-status spread helper and 2 hop idempotent credit grants) |

The unseen run surfaced three clear follow up items (`stripe.parseEventNotification`, test-file vectors and transactional auth/newsletter emails), tracked in [issue #5](https://github.com/jameyvandalen/nofreeride/issues/5). Since `v0.3.0`, webhook secrets in test files are ignored and account or newsletter emails are reported as `medium`.

### More unseen repos (first run on published `v0.3.0`)

After releasing `v0.3.0` I scanned 18 more public repos that no earlier scan or tuning had touched, using published `npx nofreeride@0.3.0` under the same rules (read-only shallow clones, nothing installed or run). They were picked beforehand, 12 of the most starred matching repos from code search and 6 random ones with 10 stars or fewer. 43 findings came back and 22 of them where `critical`, all of them where checked by hand and recorded before changing any rules:

| Category | Findings | Notes |
| --- | ---: | --- |
| Real or very likely bugs | 17 | Across 12 repos, which are not named. Includes orders fulfilled without a payment check, credits added twice on webhook retries, balance races and paid routes without a login check. 3 are open AI routes in one project that may be a deliberate public demo |
| Latent (card-only) | 7 | 2 were wrongly `critical` instead of `medium` |
| Duplicate webhook risk blocked by a unique column | 2 | The database already rejects the second insert |
| `medium` with a note to verify | 6 | Working as intended |
| Unclear or minor | 4 | All in one repo |
| False positives | 7 | 6 were `critical`. 5 were login checks through a helper the checker did not know |

I also noticed one real bug it missed: credits added twice on a webhook retry, hidden by a call that looked like a duplicate check.

`v0.3.1` fixes the two common causes of wrong `critical` results, the unknown login helpers and card-only checkouts on Stripe SDK v23. The numbers above are from before those fixes.

## Why not Semgrep or an AI review?

- **vs. Semgrep:** Semgrep is great for general security and teams already running it. `nofreeride` is a zero-config, single-command check focused only on Next.js App Router, Stripe, Supabase, and AI SDK money logic, with cross-file one-hop checks (like verifying whether a webhook helper checks `payment_status` or syncs `subscription.status`) and only `typescript` as a runtime dependency.
- **vs. an AI review:** AI reviews catch subtler business logic and cross-file flows that static rules miss, and they are worth running too. `nofreeride` gives fast, repeatable, deterministic checks in CI with zero API keys, zero network calls, and no code leaving your machine.

## Known limits

Static checks cannot inspect Supabase RLS policies, WAF or CDN rate limits, provider dashboard settings, cross-tenant org membership logic or deep multi-hop helper chains beyond direct imports and barrels.

Not covered in v1:

- Routers and frameworks outside Next.js App Router: Pages Router (`pages/api/**`), Hono, tRPC, Express and Fastify. When `pages/api/**` files exist (or a Next.js repo has 0 App Router handlers or Server Actions), `nofreeride` prints an explicit warning in terminal, Markdown and JSON output.
- AI SDKs and methods not matched yet: `@google/genai`, Replicate, OpenAI transcription (`audio.transcriptions.create`), legacy `openai` v3 (`createChatCompletion`) and Vercel AI SDK 6 agents. Direct `fetch` calls to `api.openai.com`, `api.anthropic.com`, `api.resend.com`, `generativelanguage.googleapis.com`, `api.deepseek.com` and `openrouter.ai/api` are covered.

Specific deferred edge cases and tradeoffs are tracked in [issue #5 (Known detection gaps)](https://github.com/jameyvandalen/nofreeride/issues/5).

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
      - run: npx nofreeride@0.3.1 --format md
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

The focus for now is depth on Next.js, Stripe, Supabase, and AI SDK billing logic. Other frameworks or providers will wait until there are specific requests in [Issues](https://github.com/jameyvandalen/nofreeride/issues/new/choose).

- Optional config for custom balance field names (for example `coins` instead of `credits`)
- Stronger taint tracking for pricing and billing-ID rules
- Baseline mode (ignore pre-existing findings in CI) and SARIF output if users ask for them

If you hit a false positive or a missed billing bug, open an issue or see [CONTRIBUTING.md](./CONTRIBUTING.md).

## How this was built

This project is AI assisted. I used AI to speed up writing code, tests and documentation. I directed the scope, reviewed the code, tested edge cases, verified the real repo findings by hand and reported the findings to maintainers privately.

The scanner itself doesn't use AI. It runs fixed rules locally and your code never leaves your machine.

## Security

To report a security vulnerability in `nofreeride` itself, see [SECURITY.md](./SECURITY.md).

## License

[Apache-2.0](./LICENSE) © 2026 jameyvandalen
