# DESIGN.md - `nofreeride`

> **Name:** `nofreeride` (`npx nofreeride`)
> **Tagline:** Finds the ways users can get your paid plans or API credits for free.
> **Subtitle:** Local static checker for fulfillment, pricing, credit, billing-ID, and webhook bugs in Next.js + Stripe + Supabase apps.
> **Version:** v0.1.4
> **Companion doc:** [`RULES.md`](./RULES.md)
> **License:** Apache-2.0
> **Runtime / Language:** TypeScript (Node.js >= 20)

---

## 1. Overview & Positioning

`nofreeride` focuses on **money logic** in Next.js (App Router) + Stripe + Supabase + AI SDK applications: fulfillment, pricing, credits, billing IDs, webhooks and exposed secret keys.

- Runs **100% locally** via `npx nofreeride` with zero accounts, zero API keys and zero telemetry.
- Reports findings in **plain English** with factual headlines and stable `rule-id`s for CI.
- Reports **only what it actually checked** and never claims an app is "secure."

---

## 2. Failure Patterns Targeted in v1

1. **Webhook & Fulfillment Bugs (Stripe)**
   - Missing or bypassed signature checks on webhook route entrypoints.
   - Raw-body parsing traps (`await req.json()` in webhook routes or `JSON.stringify(...)` passed to `constructEvent`).
   - Empty or optional webhook secrets (`stripe-node` only added an empty-secret guard in `22.6.2`).
   - Fulfilling `checkout.session.completed` without gating on `payment_status`.
   - Granting plans or credits from success-page URL params without retrieving the session from Stripe and checking `payment_status`.
   - Non-idempotent increments or unkeyed inserts on retried webhook events.
2. **Pricing, Billing IDs & Credit Logic**
   - Client-supplied `amount`, `unit_amount`, `credits`, or `discount` trusted server-side (including cart `.map(...)` / `.reduce(...)` / `for...of` totals and Prisma `{ increment: <client input> }` on credit fields, exempting admin-guarded handlers and plain bookkeeping fields).
   - Client-supplied `customerId` or `userId` passed straight into Stripe Billing Portal, subscriptions or credit mutations without admin or server-side ownership checks.
   - Browser-writable balances (`.update({ credits })`, `is_premium` / `isPremium` on user/profile/account-style tables or credit RPC calls inside `"use client"` code).
   - Non-atomic read-check-subtract credit deductions allowing concurrent double-spends.
3. **High-Signal Paid API Abuse & Exposed Keys**
   - Unauthenticated routes calling OpenAI, Anthropic, Vercel AI SDK, or Resend (exempting fixed-recipient contact forms, verified webhooks, and verified cron secrets).
   - Client-chosen LLM `model` parameter without a server-side allowlist.
   - Anonymous open email relays where request input controls both recipient and content.
   - `NEXT_PUBLIC_` secrets or full-length literal provider keys (including Supabase `sb_secret_` and OpenAI `sk-svcacct-`) hardcoded in source code.
4. **Operational Spend Controls**
   - OpenAI supports org and project hard spend limits (returning `429` once crossed, with a brief propagation delay).
   - On providers/plans that still rely primarily on soft alerts or high default quotas, alerts alone do not cut off traffic instantly, configure hard caps or prepaid limits where supported.

---

## 3. Scope (v1)

### Included in v1
- 14 focused static rules targeting Next.js App Router + Server Actions, Stripe, Supabase, Vercel AI SDK, OpenAI (v4+), Anthropic, and Resend.
- Auto-detection of stack dependencies (`package.json`), Next.js `proxy.ts` / `middleware.ts`, `tsconfig.json` `paths` aliases, and barrel re-exports.
- Per-file error isolation (files that fail to read/crash are skipped and listed; files with syntax errors are reported separately under `parsedWithErrors` while rules still run on TypeScript's recovered AST).
- Card-only `stripe/fulfill-unpaid-order` findings are lowered to `medium` (with an explanatory note) when at least one `checkout.sessions.create` is detected, no `paymentLinks.create` is present, and every detected checkout restricts `payment_method_types` to `["card"]`.
- Route segments named `build`, `dist`, or `coverage` inside Next.js `app/` or `src/app/` are scanned, while non-Next.js build directories (such as `android/app/build` or standalone package `dist/` folders) stay skipped.
- Handler/Server Action count in coverage output, severity-sorted findings with a `Found N issue(s): ...` summary line, and explicit `warnings` (terminal, Markdown, and JSON) when Next.js `pages/api/**` files exist or `0` App Router handlers are checked in a Next.js repo.
- Suppressed findings printed with exact `rule-id` and `file:line`.
- Minimal supply chain: only `typescript` as a runtime dependency, zero install scripts, npm provenance publishing via Node 24 OIDC.

### Out of Scope for v1
- Next.js Pages Router (`pages/api/**`).
- Supabase Row-Level Security (RLS) policy auditing, WAF/CDN rate-limit verification, and provider dashboard settings.
- Legacy `openai` v3 (`createChatCompletion`).
- Optional BYO-LLM explainer (deferred pending threat modeling for prompt injection, redaction limits, and untrusted config URLs).
- Express / Fastify / Hono, Python (FastAPI / Flask), LemonSqueezy / Paddle, and Twilio / SendGrid packs.

---

## 4. Technical Architecture

```text
nofreeride/
├── CONTRIBUTING.md         # Reporting, setup, and PR guidelines
├── DESIGN.md
├── RULES.md                # v1 rule catalog, safe patterns & limits
├── SECURITY.md             # Vulnerability reporting policy
├── LICENSE                 # Apache-2.0
├── NOTICE                  # Attribution notice
├── README.md               # Quickstart, sample output, CI snippet, roadmap
├── package.json            # Minimal deps (`typescript` only), prepack & prepublishOnly
├── src/
│   ├── cli/                # CLI entry, --help, --version, `rules`, exit codes (0/1/2)
│   ├── detector/           # Auto-detects Next.js (proxy/middleware), Stripe, Supabase, AI SDKs, Resend
│   ├── core/               # Iterative AST walker, tsconfig path + barrel resolver, runner, suppressions
│   ├── rules/
│   │   ├── stripe/         # Webhook & fulfillment rules (Rules 1-6)
│   │   ├── billing/        # Pricing, billing IDs, double-spend, browser writes (Rules 7-10)
│   │   ├── api/            # Paid route auth, client model, open email relay (Rules 11-13)
│   │   └── keys/           # NEXT_PUBLIC_ secrets & literal provider keys (Rule 14)
│   └── reporters/          # Terminal, Markdown (--format md), JSON (--format json), summary sorting
├── examples/
│   └── vulnerable-app/     # Sample vulnerable snippets for quick local testing
├── test/                   # Unit & regression test suite (Node built-in test runner)
└── .github/
    ├── assets/             # README banner image (not packed into npm tarball)
    ├── ISSUE_TEMPLATE/     # Bug / False Positive & Request a Stack Pack
    └── workflows/          # ci.yml (Node 20/22/24) & publish.yml (Node 24 OIDC provenance)
```

---

## 5. License

Licensed under **Apache-2.0** ([LICENSE](./LICENSE), [NOTICE](./NOTICE)).
