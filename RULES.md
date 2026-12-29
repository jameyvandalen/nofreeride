# RULES.md - `nofreeride` v1 Rule Specification

> **Version:** v0.1.4 (14 v1 rules)
> **Companion doc:** [`DESIGN.md`](./DESIGN.md)
> **Core principle:** Report **only what the static checker actually found** using fact-based, plain-English wording.

---

## Output, Suppression & Quality Bar

Every finding shows the **plain-English factual headline first** and a short, stable **`rule-id` underneath** (for CI config, JSON output, and inline ignores):

```text
✖ CRITICAL  No Stripe signature check found in webhook route
  Rule: stripe/webhook-not-verified
  File: app/api/webhooks/stripe/route.ts:14
  Risk: Without signature verification, forged requests can look like real Stripe payment events.
  Fix:  Read the raw request text (`await req.text()`) and verify it with `stripe.webhooks.constructEvent(...)`.
```

### Inline Suppression & Transparency
- **Single line / next line:** `// nofreeride-ignore <rule-id>` *(optional reason after `--`)*
- **Entire file:** `/* nofreeride-ignore-file <rule-id> */` at top of file.
- **Visibility:** Every run prints the count **and exact `rule-id` + `file:line`** of suppressed findings so ignore comments stay visible in terminal and CI logs (suppressed findings still do not fail CI).
- **Clean-run coverage notice:** Even when `0 findings` are reported, always print **what was scanned**, **what was NOT scanned** (RLS policies, WAF/CDN rules, provider dashboard settings, deep multi-hop helpers), and any files that **parsed with syntax errors** (rules still run on TypeScript's recovered AST).
- **`nofreeride --help` / `nofreeride rules`:** Plain-English explanation of what `nofreeride` checks, its zero-telemetry promise, and every active rule.

### Quality Bar (Mandatory)
- **Verify against current official docs when coding:** Always cross-check SDK signatures, edge cases, and framework conventions against current official docs (**Stripe**, **Supabase**, **Vercel AI SDK**, **Next.js 16**) while implementing each rule and fixture.
- **Every rule** must ship with vulnerable and clean fixtures (0 warnings on clean fixtures, without inline suppressions).

---

## v1 Rule Summary (14 Rules)

| # | Severity | Factual Plain-English Headline | Rule ID | Group |
|---|---|---|---|---|
| 1 | `critical` | No Stripe signature check found in webhook route | `stripe/webhook-not-verified` | Webhooks |
| 2 | `critical` | Stripe webhook body appears parsed as JSON before verification | `stripe/webhook-body-parsed` | Webhooks |
| 3 | `critical` | Stripe webhook secret may be empty when verifying | `stripe/webhook-secret-optional` | Webhooks |
| 4 | `high` | Stripe webhook increments credits or inserts rows without dedup key | `stripe/webhook-duplicate-risk` | Webhooks |
| 5 | `critical` | Checkout fulfillment does not check `payment_status` | `stripe/fulfill-unpaid-order` | Fulfillment |
| 6 | `critical` | Plan or credit granted from success URL without checking Stripe | `stripe/fulfill-from-success-url` | Fulfillment |
| 7 | `critical` | Checkout or credit amount comes from client input | `billing/price-from-client` | Billing |
| 8 | `critical` | Billing customer ID or target user ID comes from client input | `billing/client-supplied-id` | Billing |
| 9 | `high` | Credit balance check and deduction are not atomic | `billing/double-spend-credits` | Billing |
| 10 | `critical` | Credit or plan field updated directly from browser code | `billing/browser-writable-credits` | Billing |
| 11 | `critical` | Paid API route has no detected auth or signature check | `api/paid-route-no-auth` | Paid API |
| 12 | `high` | AI model name comes from client input without an allowlist | `api/client-chosen-model` | Paid API |
| 13 | `high` | Email route lets caller control both recipient and content | `api/open-email-relay` | Paid API |
| 14 | `critical` | Secret key prefixed with `NEXT_PUBLIC_` or hardcoded in source code | `keys/secret-exposed-to-client` | Keys |

---

## Detailed v1 Rules

### 1. Stripe Webhooks & Fulfillment

#### Rule 1 - `stripe/webhook-not-verified`
- **Headline:** No Stripe signature check found in webhook route
- **Severity:** `critical` | **Category:** `webhook`
- **Scope:** **Route entrypoints only** (`app/api/**/route.ts`, `route.js`, `route.tsx`). **Do NOT flag helper modules** (e.g., `lib/handlers.ts` switching on `event.type` after the route already verified the event).
- **Flags when:** A route entrypoint matches `webhook` + `stripe` (or reads Stripe event type strings like `checkout.session.completed`, `invoice.payment_succeeded`, `customer.subscription.*`) and handles the payload without calling `constructEvent` / `constructEventAsync` directly (or via one directly imported helper that does).
- **Considered safe:** Calls `stripe.webhooks.constructEvent(...)` / `constructEventAsync(...)` in the route entrypoint or one-hop helper.
- **Risk:** Without signature verification, forged HTTP requests can mimic Stripe payment events.
- **Fix:** Read raw body text (`await req.text()`), read `stripe-signature`, and verify with `stripe.webhooks.constructEvent(body, sig, secret)` before processing.

#### Rule 2 - `stripe/webhook-body-parsed`
- **Headline:** Stripe webhook body appears parsed as JSON before verification
- **Severity:** `critical` | **Category:** `webhook`
- **Flags when:** Inside a Stripe webhook route entrypoint, `await req.json()` / `await request.json()` is called, or `JSON.stringify(...)` is passed as the payload argument to `constructEvent(...)`.
- **Considered safe:** Passes `await req.text()`, `await req.arrayBuffer()`, or raw `Buffer` directly to `constructEvent(...)`.
- **Risk:** Re-serializing JSON alters whitespace/keys and breaks Stripe's signature verification, causing legitimate webhooks to fail.
- **Fix:** Replace `await req.json()` with `await req.text()` and pass the raw string directly to `constructEvent(...)`.

#### Rule 3 - `stripe/webhook-secret-optional`
- **Headline:** Stripe webhook secret may be empty when verifying
- **Severity:** `critical` | **Category:** `webhook`
- **Why this stays critical:** `stripe-node` only added an explicit empty-secret guard in version `22.6.2`; earlier versions could accept signatures computed against an empty secret string (`""`).
- **Flags when:** `STRIPE_WEBHOOK_SECRET` (or the variable holding it) falls back to `""` (`?? ""`, `|| ""`), OR signature verification is wrapped in a soft `if (secret) { constructEvent(...) } else { ... }` branch, **and** there is no guard throwing/returning `500` on missing/empty secret before verification runs.
- **Considered safe:** Honors a post-assignment guard (e.g., `const secret = process.env.STRIPE_WEBHOOK_SECRET ?? ""; if (!secret) return NextResponse.json({ error: ... }, { status: 500 });`) or explicit check/throw before `constructEvent(...)`.
- **Risk:** An unset or empty env var can silently bypass signature verification or allow forged empty-secret signatures.
- **Fix:** Check `if (!secret)` and fail closed (throw or return HTTP `500`) before calling `constructEvent(...)`.

#### Rule 4 - `stripe/webhook-duplicate-risk`
- **Headline:** Stripe webhook increments credits or inserts rows without dedup key
- **Severity:** `high` | **Category:** `webhook`
- **Flags when:** A Stripe webhook handler performs an **increment** (e.g. `credits + N`, `increment`, RPC adding credits) OR an **unkeyed `insert`** (not `upsert`) affecting billing/credits/orders, **without** referencing `event.id`, Checkout `session.id`, or a processed-events table/key.
- **Considered safe:** Uses idempotent `.upsert(...)`, checks/records `event.id`, or deduplicates by Checkout Session ID / unique constraint.
- **Risk:** Stripe retries webhooks on timeouts/errors; unkeyed inserts or increments can apply the same payment more than once.
- **Fix:** Record `event.id` (or Checkout `session.id`) with a `UNIQUE` constraint and skip processing when already seen, returning `200 OK`.

#### Rule 5 - `stripe/fulfill-unpaid-order`
- **Headline:** Checkout fulfillment does not check `payment_status`
- **Severity:** `critical` (or `medium` with an explanatory note when at least one `checkout.sessions.create` is detected, no `paymentLinks.create` is present, and every detected checkout explicitly restricts `payment_method_types` to `["card"]` via an unmutated options object) | **Category:** `fulfillment`
- **Flags when:** A webhook handler branches on `checkout.session.completed` and grants plans/credits/access without checking `session.payment_status` (e.g., `=== "paid"`).
- **Considered safe:** Verifies `payment_status === "paid"` (or `payment_status !== "unpaid"` per current Stripe fulfillment docs) before fulfilling. *(Verify current wording against Stripe Checkout fulfillment docs when implementing.)*
- **Risk:** Delayed payment methods (bank debits, vouchers, etc.) can fire `checkout.session.completed` before payment has actually settled.
- **Fix:** Check `session.payment_status === "paid"` before fulfilling, and handle `checkout.session.async_payment_succeeded` / `async_payment_failed` if delayed methods are enabled.

#### Rule 6 - `stripe/fulfill-from-success-url`
- **Headline:** Plan or credit granted from success URL without checking Stripe
- **Severity:** `critical` (or `medium` with an explanatory note when at least one `checkout.sessions.create` is detected, no `paymentLinks.create` is present, and every detected checkout explicitly restricts `payment_method_types` to `["card"]` via an unmutated options object) | **Category:** `fulfillment`
- **Flags when:** A success/callback route or Server Component/Action (e.g., `app/success/**`, `app/checkout/success/**`, or handler reading `searchParams` / query params like `session_id`, `paid`, `success`) writes credits/subscriptions/entitlements to the DB without calling `stripe.checkout.sessions.retrieve(...)` and verifying `payment_status`.
- **Considered safe:** Retrieves the session from Stripe server-side and checks `payment_status === "paid"` (ideally fulfilling strictly via verified webhooks and treating the success page as read-only display).
- **Risk:** Visiting the success URL directly with crafted query params can trigger fulfillment without completing payment.
- **Fix:** Fulfill orders inside verified Stripe webhooks, or retrieve the session from Stripe server-side and check `payment_status` plus idempotency.

---

### 2. Pricing, Billing IDs & Credits

#### Rule 7 - `billing/price-from-client`
- **Headline:** Checkout or credit amount comes from client input
- **Severity:** `critical` | **Category:** `billing-logic`
- **Flags when:**
  - Request body / Server Action args (including `Schema.parse(Object.fromEntries(formData))` and object-literal `Schema.parse({ amount: formData.get("amount") })`) supply **`amount`, `unit_amount`, `credits`, or `discount`** (note: do **NOT** match generic `tokens`, which collides with auth tokens) directly to Stripe Checkout/PaymentIntent creation or DB credit grants without server-side lookup, including Prisma `{ increment: <client input> }` nested under credit fields (`credits`, `balance`, `credit_balance`, `credits_remaining`, `credit_amount`, etc.). Non-credit increments like `views: { increment: body.n }`, plain bookkeeping inserts like `journal_entries.insert({ credit_amount })`, and server-side lookups from a parsed `planId` or server overrides after `...body` are not flagged.
  - **For `priceId` passed to Stripe Checkout:** do **NOT** flag `priceId` alone (Stripe still controls the charged amount for a valid Price ID). Flag **only** when the granted plan/credits are read from a *separate* client-supplied field instead of derived from the Price ID/server map.
- **Considered safe:** Resolves amounts, credit grants, and plan entitlements from a server-side lookup map or authoritative DB record.
- **Risk:** Client-controlled pricing or credit quantities can be edited in DevTools or `curl` before reaching your server.
- **Fix:** Accept only an opaque plan identifier (or server-allowlisted `priceId`) and compute prices, discounts, and credit grants strictly on the server.

#### Rule 8 - `billing/client-supplied-id`
- **Headline:** Billing customer ID or target user ID comes from client input
- **Severity:** `critical` | **Category:** `billing-logic`
- **Flags when:** Request body / query / Server Action input supplies `customerId` (or `customer`) directly into `stripe.billingPortal.sessions.create({ customer: ... })` / `stripe.subscriptions.*` / `stripe.checkout.sessions.create({ customer: ... })`, OR supplies `userId` directly into a credit deduction/grant query instead of using the authenticated server session user ID.
- **Considered safe:** Derives `userId` and Stripe `customerId` from the authenticated user record (`getUser()` / `getClaims()` → DB lookup).
- **Risk:** A caller may open another customer's Billing Portal, manage another subscription, or spend/grant credits on someone else's account.
- **Fix:** Look up the user ID and Stripe customer ID server-side from the authenticated session, never from request input.

#### Rule 9 - `billing/double-spend-credits`
- **Headline:** Credit balance check and deduction are not atomic
- **Severity:** `high` | **Category:** `billing-logic`
- **Flags when:** Code reads a numeric credit/balance field, checks `if (balance >= cost)` (or `< cost` / `<= 0`) in JS/TS, and then runs a separate `.update({ credits: balance - cost })` without an atomic SQL conditional update, RPC, or locked transaction.
- **Considered safe:** Uses a Supabase credit-deduction `.rpc(...)`, conditional SQL `UPDATE ... SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1`, or transaction with SQL `FOR UPDATE` / conditional decrement.
- **Risk:** Concurrent requests can pass the same balance check before any write commits, spending the same credits multiple times.
- **Fix:** Deduct atomically in Postgres with a `WHERE balance >= cost` condition (or Supabase RPC) and add a `CHECK (balance >= 0)` DB constraint.

#### Rule 10 - `billing/browser-writable-credits`
- **Headline:** Credit or plan field updated directly from browser code
- **Severity:** `critical` | **Category:** `billing-logic`
- **Flags when:** Inside a `"use client"` file (or client hook/component), a database client call (`.update(...)`, `.upsert(...)`, `.insert(...)`, `updateDoc`, `setDoc`) modifies billing/entitlement columns such as `credits`, `balance`, `plan`, `tier`, `subscription_status`, or `is_pro`, OR modifies `is_premium` / `isPremium` on a user/profile/account-style table or Firestore collection (content tables like `articles`, `user_posts`, and subcollections like `users/{uid}/posts/{id}` are excluded).
- **Considered safe:** All billing/credit writes happen in server-only Route Handlers, Server Actions, or verified webhooks. *(Note: actual database protection also depends on Supabase RLS, which `nofreeride` does not inspect.)*
- **Risk:** Even if RLS happens to block it today, placing balance/plan updates in browser code signals trust in the client and breaks immediately if a policy is loosened.
- **Fix:** Move all credit, balance, and plan mutations strictly to server-side handlers/RPCs backed by server-verified auth or Stripe webhooks.

---

### 3. Paid API Abuse & Exposed Keys

#### Rule 11 - `api/paid-route-no-auth`
- **Headline:** Paid API route has no detected auth or signature check
- **Severity:** `critical` | **Category:** `paid-api`
- **Flags when:** A Next.js Route Handler (`app/api/**/route.ts`) or `"use server"` Server Action invokes a paid SDK (`openai`, `@anthropic-ai/sdk`, Vercel AI SDK `ai` / `@ai-sdk/*` `generateText`, `streamText`, `generateObject`, `streamObject`, `embed`, `embedMany`, and `ai`-imported `generateImage` / `generateSpeech` / `experimental_` variants, `resend`, or known paid API hosts via `fetch`) with no detected auth/signature check in the handler, **within one same-file helper, or within one direct import**. Local non-paid functions sharing a Vercel AI SDK name (such as a local `embed()` helper) and fixed-recipient Resend helpers (including when every call passes a string literal or `process.env.X` for `to`) are ignored.
- **Exemptions (considered safe):**
  - Valid server auth checks: NextAuth/Auth.js `auth()`, `getServerSession()`, Clerk `auth()` / `currentUser()`, Firebase `verifyIdToken()`, **Supabase `getUser()` or `getClaims()`**.
  - **Do NOT accept bare Supabase `getSession()`** (Supabase explicitly warns server code must not trust it).
  - Verified **webhook signature** (e.g., Stripe `constructEvent` / Svix / provider HMAC check), preventing false alarms on receipt emails sent from a Stripe webhook.
  - Verified **cron secret** (comparing an inbound request header against `CRON_SECRET`, `INTERNAL_API_SECRET`, `API_SECRET`, `WEBHOOK_SECRET`, or `ADMIN_SECRET`).
- **Next.js 16 `proxy.ts` / `middleware.ts` note:** Detect both files, but **do NOT auto-downgrade severity just because the file exists** (many only refresh sessions).
- **Risk:** Unauthenticated callers or bots can invoke paid AI or email endpoints directly and generate unexpected charges.
- **Fix:** Require verified authentication (or webhook/cron signature) and return `401`/`403` before calling the paid provider.

#### Rule 12 - `api/client-chosen-model`
- **Headline:** AI model name comes from client input without an allowlist
- **Severity:** `high` | **Category:** `paid-api`
- **Flags when:** A request body field or Server Action argument (`model`, `modelId`, etc.) is passed straight into OpenAI, Anthropic, or Vercel AI SDK (`generateText` / `streamText` / `chat.completions.create` / `messages.create`) without checking it against a server-side allowlist (array `.includes(...)`, `Set.has(...)`, `switch`, Zod `z.enum(...)`, or lookup map).
- **Considered safe:** Model is hardcoded on the server, or validated against an explicit allowlist/enum mapping user plan → allowed model.
- **Risk:** Callers can swap a cheap default model for the most expensive model available on your provider account.
- **Fix:** Validate `model` against a server-side allowlist (e.g., `z.enum([...])`) tied to the user's plan, or hardcode the model on the server.

#### Rule 13 - `api/open-email-relay`
- **Headline:** Email route lets caller control both recipient and content
- **Severity:** `high` | **Category:** `paid-api`
- **Flags when:** A Route Handler / Server Action calling `resend.emails.send(...)` (or Resend HTTP API) takes **both** the recipient (`to`) **and** message content (`html`, `text`, `body`, or `subject`) from request input without verified auth or a server-side recipient allowlist (e.g., your own fixed support address).
- **Considered safe:** Either `to` is fixed/server-derived (e.g., contact form sending only to your team inbox, or authenticated user's verified email) OR message content comes from a fixed server template.
- **Risk:** Attackers can use your Resend account and domain reputation to send spam or phishing emails and run up overage charges.
- **Fix:** Hardcode either the recipient (`to: SUPPORT_EMAIL`) or the email template, and require auth/CAPTCHA/rate limiting on any public form.

#### Rule 14 - `keys/secret-exposed-to-client`
- **Headline:** Secret key prefixed with `NEXT_PUBLIC_` or hardcoded in source code
- **Severity:** `critical` | **Category:** `keys`
- **Tightened rules to avoid false alarms:**
  - **Do NOT flag bare `re_`** (matches Stripe refund IDs like `re_1234...`). Match full-length realistic key formats only (`sk-proj-...`, `sk-ant-...`, `sk_live_...`, `rk_live_...`, `whsec_...`, Supabase `sb_secret_...`, and `re_[A-Za-z0-9_]{32,}` only in key/Resend context).
  - **Do NOT flag non-public `process.env.OPENAI_API_KEY`** in a `"use client"` file (Next.js strips non-`NEXT_PUBLIC_` env vars to empty/`undefined` in browser bundles, so the secret doesn't leak).
- **Flags when:**
  - A sensitive key name (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `RESEND_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_SECRET_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `TWILIO_AUTH_TOKEN`) is prefixed with **`NEXT_PUBLIC_`**, **OR**
  - A **full-length literal secret key** appears in source code (client or server).
- **Considered safe:** Server-only `process.env.<KEY>` without `NEXT_PUBLIC_`, and Stripe IDs like `re_1N2x...` (refund IDs).
- **Risk:** `NEXT_PUBLIC_` env vars and literal strings in client modules are bundled straight into browser JavaScript.
- **Fix:** Remove the `NEXT_PUBLIC_` prefix, keep SDK calls server-side, and rotate any key that was ever committed or deployed.

---

## Route Inventory & Footer (Non-Failing)

- **Route Inventory Note (replaces old `api/paid-route-no-limit`):** List detected paid API routes and note cleanly that rate limits enforced in a WAF (e.g., Cloudflare), provider dashboard, or credit system cannot be verified statically.
- **Hard Spend Limit Footer (replaces old Rule 12):** Concise 2-line reminder at the end of runs:
  - Enable hard org/project spend limits where supported (OpenAI supports org/project hard limits returning `429` once crossed, with a brief propagation delay).
  - Keep prepaid balances / low auto-reload caps on providers that rely primarily on soft alerts.

---

## Deferred / Roadmap Rules (Out of v1)
- `api/paid-route-no-limit` *(now a route-inventory note only)*
- `ai/no-output-token-limit` & `ai/no-input-size-limit` *(high false-positive noise on chat routes; overlaps with cost-regression linters)*
- Express / Fastify / Hono raw-body middleware order checks
- Next.js Pages Router support
- Python (FastAPI / Flask) pack via `tree-sitter`
- LemonSqueezy / Paddle & Twilio / SendGrid packs
- Optional BYO-LLM explainer *(requires dedicated threat model for prompt injection from code comments, incomplete redaction guarantees, and untrusted repo config `baseUrl`)*
