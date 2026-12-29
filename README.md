# nofreeride

Local static checker for Next.js (App Router), Stripe, Supabase and AI SDK apps. It catches fulfillment, pricing, credit, billing-ID and webhook bugs that let users get paid plans or API credits for free.

It runs locally with no account, no API key, no telemetry and no network calls. The only runtime dependency is `typescript`, and there are no install scripts.

## Example

```ts
// app/api/checkout/route.ts
const { customerId, amount } = await req.json();

const session = await stripe.checkout.sessions.create({
  mode: "payment",
  customer: customerId,
  line_items: [
    {
      price_data: {
        currency: "usd",
        unit_amount: amount * 100,
        product_data: { name: "Credit Pack" },
      },
      quantity: 1,
    },
  ],
  success_url: "https://example.com/checkout/success?paid=true",
});
```

Anyone can edit `amount` in DevTools or `curl` to buy credits for pennies or swap `customerId` to attach the checkout to another user's Stripe account.

Running `npx nofreeride ./examples/vulnerable-app` (output trimmed):

```text
nofreeride (local money-logic check)
Detected: Next.js, Stripe, Supabase, Vercel AI SDK, Resend

✖ CRITICAL  Checkout or credit amount comes from client input
  Rule: billing/price-from-client
  File: app/api/checkout/route.ts:16:11
  Risk: Client-controlled pricing or credit quantities can be edited in DevTools or `curl` before reaching your server.
  Fix:  Accept only an opaque plan identifier (or server-allowlisted `priceId`) and compute prices, discounts, and credit grants strictly on the server.

✖ CRITICAL  Billing customer ID or target user ID comes from client input
  Rule: billing/client-supplied-id
  File: app/api/checkout/route.ts:11:5
  Risk: A caller may open another customer's Billing Portal, manage another subscription, or spend/grant credits on someone else's account.
  Fix:  Look up the user ID and Stripe customer ID server-side from the authenticated session, never from request input.
```

## Quick start

```bash
npx nofreeride
npx nofreeride apps/web   # for monorepos, point at the Next.js app folder
npx nofreeride rules
npx nofreeride --help
```

Every run also prints a paid API route inventory, any suppressed findings (with rule and `file:line`), what was scanned and what was not scanned. A run with `0 findings` does not mean an app is secure.

## What it checks (v1, 14 rules)

- Stripe webhooks and fulfillment: unverified routes, `req.json()` before `constructEvent`, empty webhook secrets, missing `event.id` or session deduplication, fulfilling without checking `payment_status` and granting access from success-page URL params.
- Pricing, billing IDs and credits: client-supplied checkout or credit amounts, client-supplied `customerId` or `userId`, non-atomic credit check-and-subtract logic and credit or plan writes in `"use client"` files.
- Paid APIs and exposed keys: paid AI or email routes without verified auth or signature checks, client-chosen AI models without an allowlist, open email relays, and `NEXT_PUBLIC_` or hardcoded secret keys.

Full rule details, safe patterns and exemptions are in [RULES.md](./RULES.md). Design notes are in [DESIGN.md](./DESIGN.md).

## Real-world testing notes

Before `v0.1.0`, I tested `nofreeride` locally against a small set of public Next.js + Stripe + Supabase + AI repositories (roughly 1,000+ JS/TS files total) to shake out false positives and missed patterns. That sample is still small, so treat it as an initial sanity check rather than a formal benchmark.

Clean reference templates that produced 0 findings on `v0.1.0`:
- `vercel/chatbot` (`a8989b5`, 156 files, 23 handlers)
- `mickasmt/next-saas-stripe-starter` (`c6df229`, 168 files, 6 handlers)
- `KolbySisk/next-supabase-stripe-starter` (`9839fd4`, 57 files, 7 handlers)

## Known limits

Static checks cannot inspect Supabase RLS policies, WAF or CDN rate limits, provider dashboard settings, cross-tenant org membership logic, or deep multi-hop helper chains beyond direct imports and barrels. Legacy `openai` v3 (`createChatCompletion`) and Next.js Pages Router (`pages/api/**`) are not covered in v1. If a Next.js repo has 0 App Router handlers or Server Actions, `nofreeride` prints an explicit warning.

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
      - run: npx nofreeride@0.1.2 --format md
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

- Run a larger local scan across public opensource Stripe apps to measure real findings vs false positives
- Optional config for custom balance field names (for example `coins` instead of `credits`)
- Stronger taint tracking for pricing and billing-ID rules
- Baseline mode (ignore pre-existing findings in CI) and SARIF output if users ask for them

If you hit a false positive or a missed billing bug, open an issue.

## Security

To report a security vulnerability in `nofreeride` itself, see [SECURITY.md](./SECURITY.md).

## License

[Apache-2.0](./LICENSE) © 2026 jameyvandalen
