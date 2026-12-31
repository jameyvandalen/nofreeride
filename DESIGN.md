# Design notes

`nofreeride` (`npx nofreeride`) is a local static checker for money logic in Next.js App Router, Stripe, Supabase and AI SDK apps. It targets fulfillment, pricing, credits, billing IDs, webhooks and exposed secret keys.

Current version: `v0.3.1` (Apache-2.0, Node.js >= 20). Rule details are in [RULES.md](./RULES.md).

## Goals

- Run locally with no accounts, no API keys, no telemetry and no network calls.
- Report findings in plain English with factual headlines and stable rule IDs for CI.
- Report only what was actually checked and never claim an app is secure.
- Keep the supply chain minimal: `typescript` is the only runtime dependency, with no install scripts and npm provenance publishing via Node 24 OIDC.

## Failure patterns targeted in v1

1. Stripe webhooks and fulfillment
   - Missing or bypassed signature checks on webhook routes.
   - Raw-body parsing mistakes (`await req.json()` in webhook routes or `JSON.stringify(...)` passed to `constructEvent`).
   - Empty or optional webhook secrets (`stripe-node` only added an empty-secret guard in `22.6.2`).
   - Fulfilling `checkout.session.completed` without checking `payment_status`.
   - Granting plans or credits from success-page URL params without retrieving the session from Stripe and checking `payment_status`.
   - Non-idempotent increments or unkeyed inserts on retried webhook events.

2. Pricing, billing IDs and credits
   - Client-supplied `amount`, `unit_amount`, `credits`, or `discount` trusted on the server (including cart `.map(...)`, `.reduce(...)`, `for...of` totals and Prisma `{ increment: <client input> }` on credit fields, admin-guarded handlers and plain bookkeeping fields are exempted).
   - Client-supplied `customerId` or `userId` passed straight into Stripe Billing Portal, subscriptions, or credit mutations without admin or server-side ownership checks.
   - Browser-writable balances (`.update({ credits })`, `is_premium` or `isPremium` on user/profile/account-style tables, or credit RPC calls inside `"use client"` code).
   - Non-atomic read-check-subtract credit deductions that allow concurrent double-spends.

3. Paid API abuse and exposed keys
   - Unauthenticated routes calling OpenAI, Anthropic, Vercel AI SDK, or Resend (fixed-recipient contact forms, verified webhooks and verified cron secrets are exempted).
   - Client-chosen LLM `model` parameters without a server-side allowlist.
   - Open email relays where request input controls both recipient and content.
   - `NEXT_PUBLIC_` secrets or full-length literal provider keys (including Supabase `sb_secret_` and OpenAI `sk-svcacct-`) hardcoded in source code.

4. Operational spend controls
   - OpenAI supports org and project hard spend limits (returning `429` once crossed, after a short propagation delay).
   - On providers or plans that rely on soft alerts or high default quotas, alerts alone do not cut off traffic right away, so hard caps or prepaid limits should be set in the provider dashboard.

## Scope (v1)

Included:

- 15 static rules for Next.js App Router, Server Actions, Stripe, Supabase, Vercel AI SDK, OpenAI (v4+), Anthropic and Resend.
- Auto-detection of stack dependencies (`package.json`), Next.js `proxy.ts` and `middleware.ts`, `tsconfig.json` `paths` aliases and barrel re-exports.
- Per-file error isolation. Files that fail to read or crash are skipped and listed, files with syntax errors are reported under `parsedWithErrors` while rules still run on TypeScript's recovered AST.
- Card-only `stripe/fulfill-unpaid-order` and `stripe/fulfill-from-success-url` findings are lowered to `medium` (with a note) when at least one `checkout.sessions.create` is found, no `paymentLinks.create` is present and every detected checkout restricts `payment_method_types` (`allowed_payment_method_types` since Stripe SDK v23) to `["card"]`.
- Route folders named `build`, `dist`, or `coverage` inside Next.js `app/` or `src/app/` are scanned. Non-Next.js build directories (such as `android/app/build` or standalone package `dist/` folders) stay skipped.
- Handler and Server Action counts in coverage output, severity-sorted findings with a `Found N issue(s): ...` summary line and explicit `warnings` (terminal, Markdown and JSON) when Next.js `pages/api/**` files exist or `0` App Router handlers are checked in a Next.js repo.
- Suppressed findings are printed with their `rule-id` and `file:line`.

Out of scope for v1:

- Next.js Pages Router (`pages/api/**`), Hono, tRPC, Express and Fastify.
- Supabase Row-Level Security (RLS) policy auditing, WAF or CDN rate limits and provider dashboard settings.
- `@google/genai`, Replicate, OpenAI transcription (`audio.transcriptions.create`), legacy `openai` v3 (`createChatCompletion`) and Vercel AI SDK 6 agents.
- Optional BYO-LLM explainer (deferred until prompt injection, redaction limits and untrusted config URLs are threat-modeled).
- Python (FastAPI, Flask), LemonSqueezy, Paddle, Twilio and SendGrid packs.

## Code layout

- `src/cli/` handles the CLI entry, `--help`, `--version`, `rules` and exit codes (`0`, `1`, `2`).
- `src/detector/` detects Next.js (`proxy.ts` and `middleware.ts`), Stripe, Supabase, AI SDKs and Resend.
- `src/core/` holds the iterative AST walker, `tsconfig` path and barrel resolver, runner, rule metadata and inline suppressions.
- `src/rules/` groups the 15 rules under `stripe/`, `billing/`, `api/` and `keys/`.
- `src/reporters/` formats terminal, Markdown (`--format md`) and JSON (`--format json`) output.
- `examples/vulnerable-app/` provides sample vulnerable routes for local testing.
- `test/` runs unit and regression tests with Node's built-in test runner.

## License

Licensed under Apache-2.0 ([LICENSE](./LICENSE), [NOTICE](./NOTICE)).
