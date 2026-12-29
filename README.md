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

Every run sorts findings by severity (`critical` to `info`) and prints a summary line, a paid API route inventory, any suppressed findings (with rule and `file:line`), what was scanned and what was not scanned. A run with `0 findings` does not mean an app is secure.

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

## What it checks (v1, 14 rules)

| Area | What it catches |
| --- | --- |
| **Stripe webhooks and fulfillment** | Unverified routes, `req.json()` before `constructEvent`, empty webhook secrets, missing `event.id` or session deduplication, fulfilling without checking `payment_status`, granting access from success-page URL params |
| **Pricing, billing IDs and credits** | Client supplied checkout or credit amounts (including `{ increment: body.credits }`), client-supplied `customerId` or `userId`, non-atomic credit check-and-subtract logic, credit, plan or `is_premium` writes in `"use client"` files |
| **Paid APIs and exposed keys** | Paid AI (including image and speech) or email routes without verified auth or signature checks, client-chosen AI models without an allowlist, open email relays, `NEXT_PUBLIC_` or hardcoded secret keys |

Full rule details, safe patterns and exemptions are in [RULES.md](./RULES.md). Design notes are in [DESIGN.md](./DESIGN.md).

## Real-world testing notes

On `v0.1.3`, I scanned 32 public Next.js + Stripe + Supabase + AI repositories locally (read-only clones, no dependencies installed, no repo code executed). Five repos had no App Router handlers and were excluded from the totals below.

Totals across the 27 App Router repos (3,901 JS/TS files, 344 handlers and Server Actions, 0 parse-skipped files):

- 10 repos reported 0 findings
- 60 total findings (down from 62 on `v0.1.1` after fixing a repeat false positive in `v0.1.2`):
  - 16 real exploitable findings across 6 repos (privately reported to maintainers, unfixed repos are not named here)
  - 21 demo-only findings in official SDK example routes (4 open email relays and 17 unauthenticated demos)
  - 10 latent findings across 9 repos (missing `payment_status` checks, mitigated today by `payment_method_types: ["card"]`)
  - 6 schema-mitigated or retry-error findings across 6 repos (no duplicate grants)
  - 1 subtle replay-risk finding (unsigned query parameter on a signed webhook)
  - 6 single-repo false positives across 6 repos (0 repeat false positives)

Clean reference templates that produced 0 findings on `v0.1.3`:
- `vercel/chatbot` (`a8989b5`, 156 files, 23 handlers)
- `mickasmt/next-saas-stripe-starter` (`c6df229`, 168 files, 6 handlers)
- `KolbySisk/next-supabase-stripe-starter` (`9839fd4`, 57 files, 7 handlers)

## Known limits

Static checks cannot inspect Supabase RLS policies, WAF or CDN rate limits, provider dashboard settings, cross-tenant org membership logic or deep multi-hop helper chains beyond direct imports and barrels. Legacy `openai` v3 (`createChatCompletion`) and Next.js Pages Router (`pages/api/**`) are not covered in v1. Whenever Next.js `pages/api/**` files exist (or a Next.js repo has 0 App Router handlers or Server Actions), `nofreeride` prints an explicit warning in terminal, Markdown and JSON output.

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
      - run: npx nofreeride@0.1.3 --format md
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

If you hit a false positive or a missed billing bug, open an issue.

## Security

To report a security vulnerability in `nofreeride` itself, see [SECURITY.md](./SECURITY.md).

## License

[Apache-2.0](./LICENSE) © 2026 jameyvandalen
