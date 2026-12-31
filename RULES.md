# Rules (`v0.3.1`)

`nofreeride` includes 15 v1 rules. It reports only what the static checker found, using factual headlines and stable rule IDs for CI config, JSON output and inline ignores. Companion design notes are in [DESIGN.md](./DESIGN.md).

## Output and suppressions

Each finding prints a plain headline first and the rule ID underneath:

```text
✖ CRITICAL  No Stripe signature check found in webhook route
  Rule: stripe/webhook-not-verified
  File: app/api/webhooks/stripe/route.ts:14
  Risk: Without signature verification, forged requests can look like real Stripe payment events.
  Fix:  Read the raw request text (`await req.text()`) and verify it with `stripe.webhooks.constructEvent(...)`.
```

Inline suppressions:

- Single line or next line: `// nofreeride-ignore <rule-id>` (optional reason after `--`)
- Entire file: `/* nofreeride-ignore-file <rule-id> */` at the top of the file

Every run lists the count, `rule-id` and `file:line` of suppressed findings so ignore comments stay visible in terminal and CI logs. Suppressed findings do not fail CI.

Even when 0 findings are reported, the output prints what was scanned, what was not scanned (RLS policies, WAF/CDN rules, provider dashboard settings, deep multi-hop helpers) and any files that parsed with syntax errors (rules still run on TypeScript's recovered AST).

Each rule is tested against vulnerable and clean fixtures without inline suppressions.

## Rule summary

| # | Severity | Headline | Rule ID | Group |
| --- | --- | --- | --- | --- |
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
| 11 | `critical` | Plan or tier saved to an account comes from client input | `billing/plan-from-client` | Billing |
| 12 | `critical` | Paid API route has no detected auth or signature check | `api/paid-route-no-auth` | Paid API |
| 13 | `high` | AI model name comes from client input without an allowlist | `api/client-chosen-model` | Paid API |
| 14 | `high` | Email route lets caller control both recipient and content | `api/open-email-relay` | Paid API |
| 15 | `critical` | Secret key prefixed with `NEXT_PUBLIC_` or hardcoded in source code | `keys/secret-exposed-to-client` | Keys |

## Stripe webhooks and fulfillment

### 1. `stripe/webhook-not-verified` (`critical`)

No Stripe signature check found in webhook route.

- Scope: route entrypoints only (`app/api/**/route.ts`, `route.js`, `route.tsx`). Helper modules (such as `lib/handlers.ts` switching on `event.type` after the route verified the event) are ignored.
- Flags when: a route entrypoint matches `webhook` and `stripe` (or reads Stripe event strings like `checkout.session.completed`, `invoice.payment_succeeded`, or `customer.subscription.*`) and handles the payload without calling `constructEvent` or `constructEventAsync` directly or through one directly imported helper.
- Safe pattern: call `stripe.webhooks.constructEvent(...)` or `constructEventAsync(...)` in the route entrypoint or a one-hop helper.
- Risk: forged HTTP requests can mimic Stripe payment events.
- Fix: read raw body text (`await req.text()`), read `stripe-signature` and verify with `stripe.webhooks.constructEvent(body, sig, secret)` before processing.

### 2. `stripe/webhook-body-parsed` (`critical`)

Stripe webhook body appears parsed as JSON before verification.

- Flags when: a Stripe webhook route entrypoint calls `await req.json()` or `await request.json()`, or passes `JSON.stringify(...)` as the payload argument to `constructEvent(...)`.
- Safe pattern: pass `await req.text()`, `await req.arrayBuffer()`, or a raw `Buffer` directly to `constructEvent(...)`.
- Risk: re-serializing JSON alters whitespace or key ordering and breaks Stripe signature verification.
- Fix: replace `await req.json()` with `await req.text()` and pass the raw string directly to `constructEvent(...)`.

### 3. `stripe/webhook-secret-optional` (`critical`)

Stripe webhook secret may be empty when verifying. `stripe-node` only added an explicit empty-secret guard in `22.6.2`, earlier versions could accept signatures computed with an empty string.

- Flags when: `STRIPE_WEBHOOK_SECRET` (or the variable holding it) falls back to `""` (`?? ""`, `|| ""`), or signature verification sits inside a soft `if (secret) { constructEvent(...) } else { ... }` branch, with no guard throwing or returning `500` on a missing/empty secret before verification runs.
- Safe pattern: fail closed on a missing or empty secret before `constructEvent(...)`, for example `const secret = process.env.STRIPE_WEBHOOK_SECRET ?? ""; if (!secret) return NextResponse.json({ error: ... }, { status: 500 });`.
- Risk: an unset or empty env var can bypass verification or allow forged empty-secret signatures.
- Fix: check `if (!secret)` and throw or return HTTP `500` before calling `constructEvent(...)`.

### 4. `stripe/webhook-duplicate-risk` (`high`)

Stripe webhook increments credits or inserts rows without dedup key.

- Flags when: a Stripe webhook handler increments credits (`credits + N`, `increment`, Drizzle `` sql`${users.credits} + 100` ``, or an RPC adding credits) or performs an unkeyed `insert` (not `upsert`) on billing, credits or orders without referencing `event.id`, Checkout `session.id` or a processed-events table or key.
- Safe pattern: use idempotent `.upsert(...)`, check and record `event.id`, or deduplicate by Checkout Session ID or a unique constraint.
- Risk: Stripe retries webhooks on timeouts and errors, so unkeyed inserts or increments can apply the same payment more than once.
- Fix: record `event.id` with a `UNIQUE` constraint and skip processing when already seen, returning `200 OK`. For credit grants, use the Checkout `session.id` as the key because Stripe can sometimes send two different events for the same payment.

### 5. `stripe/fulfill-unpaid-order` (`critical`, or `medium` for card-only checkouts)

Checkout fulfillment does not check `payment_status`.

- Severity is lowered to `medium` (with an explanatory note) when at least one `checkout.sessions.create` is detected, no `paymentLinks.create` is present and every detected checkout explicitly restricts `payment_method_types` (`allowed_payment_method_types` since Stripe SDK v23) to `["card"]` via an unmutated options object.
- Flags when: a webhook handler branches on `checkout.session.completed` and grants plans, credits, or access without checking `session.payment_status`.
- Safe pattern: check `payment_status !== "unpaid"` before fulfilling. `payment_status === "paid"` also passes but it skips checkouts where Stripe returns `no_payment_required`.
- Risk: delayed payment methods (bank debits, vouchers) can fire `checkout.session.completed` before payment settles.
- Fix: check `session.payment_status !== "unpaid"` before fulfilling and handle `checkout.session.async_payment_succeeded` and `async_payment_failed` if delayed methods are enabled.

### 6. `stripe/fulfill-from-success-url` (`critical`, or `medium` for card-only checkouts)

Plan or credit granted from success URL without checking Stripe.

- Uses the same card-only severity downgrade as `stripe/fulfill-unpaid-order`.
- Flags when: a success/callback route, Server Component, or Server Action (for example `app/success/**`, `app/checkout/success/**`, or a handler reading `searchParams` or query params like `session_id`, `paid`, or `success`) writes credits, subscriptions, or entitlements without calling `stripe.checkout.sessions.retrieve(...)` and checking `payment_status`.
- Safe pattern: retrieve the session from Stripe on the server and check `payment_status !== "unpaid"` (ideally fulfill only in verified webhooks and keep the success page read-only).
- Risk: visiting the success URL directly with crafted query params can trigger fulfillment without paying.
- Fix: fulfill inside verified Stripe webhooks, or retrieve the session from Stripe server-side and check `payment_status` plus idempotency.

## Pricing, billing IDs and credits

### 7. `billing/price-from-client` (`critical`)

Checkout or credit amount comes from client input.

- Flags when: request body or Server Action args (including `Schema.parse(Object.fromEntries(formData))` and object-literal `Schema.parse({ amount: formData.get("amount") })`) supply `amount`, `unit_amount`, `credits`, or `discount` directly to Stripe Checkout/PaymentIntent creation or DB credit grants without a server-side lookup. This includes Prisma `{ increment: <client input> }` nested under credit fields (`credits`, `balance`, `credit_balance`, `credits_remaining`, `credit_amount` and similar).
- Ignored: generic `tokens` (collides with auth tokens), non-credit increments like `views: { increment: body.n }`, plain bookkeeping inserts like `journal_entries.insert({ credit_amount })`, server-side lookups from a parsed `planId` and server overrides placed after `...body`.
- Stripe `priceId` alone is not flagged because Stripe controls the charged amount for a valid Price ID. It is only flagged when the granted plan or credits come from a separate client-supplied field instead of being derived from the Price ID or server map.
- Lowered to `medium` (with a note) for donations and tips since visitors are meant to choose the amount. Detected from the route or action name, `submit_type: "donate"`, a fixed `donation` or `tip` type in the metadata or a product name like `Donation to ...`. Stays `critical` when the checkout also sets credits, a plan, a tier or a discount. Names in other languages are not recognized.
- Safe pattern: resolve amounts, credit grants and plan entitlements from a server-side lookup map or database record.
- Risk: client-controlled pricing or credit quantities can be edited in DevTools or `curl` before reaching the server.
- Fix: accept only an opaque plan identifier (or server-allowlisted `priceId`) and compute prices, discounts and credit grants on the server.

### 8. `billing/client-supplied-id` (`critical`)

Billing customer ID or target user ID comes from client input.

- Flags when: request body, query params, or Server Action input supply `customerId` (or `customer`) directly into `stripe.billingPortal.sessions.create({ customer: ... })`, `stripe.subscriptions.*`, or `stripe.checkout.sessions.create({ customer: ... })` or pass `userId` to a Supabase credit update without using the authenticated session user ID.
- Not detected: Prisma or Drizzle credit updates where only the user ID comes from the client, such as `where: { id: body.userId }`.
- Safe pattern: derive `userId` and Stripe `customerId` from the authenticated user record (`getUser()` or `getClaims()`, then DB lookup).
- Risk: a caller can open another customer's Billing Portal, manage another subscription, or spend/grant credits on someone else's account.
- Fix: look up the user ID and Stripe customer ID server-side from the authenticated session.

### 9. `billing/double-spend-credits` (`high`)

Credit balance check and deduction are not atomic.

- Flags when: code reads a numeric credit or balance field, checks `if (balance >= cost)` (or `< cost` / `<= 0`) in JS/TS and then runs a separate `.update({ credits: balance - cost })`, unguarded Prisma `{ decrement }` or unguarded Drizzle `` .set({ credits: sql`${users.credits} - 1` }) `` without an atomic SQL conditional update, RPC or locked transaction.
- Safe pattern: use a Supabase credit-deduction `.rpc(...)`, conditional SQL `UPDATE ... SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1`, Prisma `updateMany` with `gte`, a Drizzle `.set(...).where(...)` guard on the same update covering the deducted amount (`gte(users.credits, cost)`, `gt(users.credits, 0)` when subtracting `1` or equivalent raw `sql` guard), or a `Serializable` transaction.
- Risk: concurrent requests can pass the same balance check before any write commits and spend the same credits more than once.
- Fix: deduct atomically in Postgres with `WHERE balance >= cost` (or a Supabase RPC) and add a `CHECK (balance >= 0)` constraint.

### 10. `billing/browser-writable-credits` (`critical`)

Credit or plan field updated directly from browser code.

- Flags when: inside a `"use client"` file (or client hook/component), a database client call (`.update(...)`, `.upsert(...)`, `.insert(...)`, `updateDoc`, `setDoc`) modifies billing or entitlement columns such as `credits`, `balance`, `plan`, `tier`, `subscription_status`, or `is_pro`, or modifies `is_premium` / `isPremium` on a user/profile/account-style table or Firestore collection. Content tables (like `articles` or `user_posts`) and subcollections (like `users/{uid}/posts/{id}`) are excluded.
- Safe pattern: keep all billing and credit writes in server-only Route Handlers, Server Actions, or verified webhooks. Database protection also depends on Supabase RLS, which `nofreeride` does not inspect.
- Risk: even if RLS blocks it today, writing balances or plans from browser code breaks as soon as a policy is loosened.
- Fix: move credit, balance and plan mutations to server-side handlers or RPCs backed by verified auth or Stripe webhooks.

### 11. `billing/plan-from-client` (`critical`)

Plan or tier saved to an account comes from client input.

- Flags when: a Route Handler or Server Action updates a plan field (`plan`, `tier`, `subscription_tier`, `planType` and similar) on a user, profile, subscription, organization or similar table with a value from the request. Covers Supabase, Prisma, Drizzle and Mongoose updates.
- Checking that the plan name is valid (`["free", "pro"].includes(plan)`) does not count as safe because the user can still pick `pro`.
- Lowered to `medium` (with a note) when a payment check is found but the plan still comes from the request, when paid plans are only blocked under a condition (`if (paymentsEnabled && plan !== "free") return ...`) or when there is a permission check the scanner does not recognize, such as `requireFounder()`, `is_owner` or a non admin role.
- Ignored: admin checks, internal routes with a secret header, development only routes, plan changes billed through `stripe.subscriptions.update`, code that only allows `free` or a downgrade, writes with a pending status and unrelated tables such as `workouts`.
- Not detected: custom column names, plans calculated from the request in several steps and `.update(body)` with the whole request body.
- Safe pattern: read the plan from a verified Stripe webhook, a retrieved Stripe session or a stored order.
- Risk: a user can send any plan name and give themselves a paid plan.
- Fix: set the plan after a verified payment. If only staff should change plans, require an admin check.

## Paid API abuse and exposed keys

### 12. `api/paid-route-no-auth` (`critical`)

Paid API route has no detected auth or signature check.

- Flags when: a Next.js Route Handler (`app/api/**/route.ts`) or `"use server"` Server Action invokes a paid SDK (`openai` v4+ `chat.completions.create`, `responses.create`, `images.generate`, `audio.speech.create`, `embeddings.create`. `@anthropic-ai/sdk` `messages.create`, `messages.stream`, Vercel AI SDK `generateText`, `streamText`, `generateObject`, `streamObject`, `embed`, `embedMany` and `ai`-imported `generateImage`, `generateSpeech`, or `experimental_` variants, `resend` `emails.send`, `batch.send` or direct `fetch` calls to `api.openai.com`, `api.anthropic.com`, `api.resend.com`, `generativelanguage.googleapis.com`, `api.deepseek.com`, or `openrouter.ai/api`) with no detected auth or signature check in the handler, within one same-file helper, or within one direct import.
- Ignored: local non-paid functions sharing a Vercel AI SDK name (such as a local `embed()` helper) and fixed-recipient Resend helpers (including when every call passes a string literal or `process.env.X` for `to`).
- Accepted auth checks: NextAuth/Auth.js `auth()`, `getServerSession()`, Clerk `auth()` / `currentUser()`, Firebase `verifyIdToken()`, `jose` `jwtVerify()` (uncaught, fail-closed `try/catch` or via a helper whose return value is guarded in the route, `decodeJwt()` is not accepted), Supabase `getUser()` / `getClaims()`, verified webhook signatures (Stripe `constructEvent`, Svix, or provider HMAC checks) and fail-closed inbound secret header checks via `req.headers.get(...)` or Next.js `headers().get(...)` against secret env vars (names containing `SECRET`, `KEY`, `TOKEN` or `PASSWORD` as whole `_`-separated parts, excluding `PUBLIC`, `PUBLISHABLE`, `ANON` and spoofable headers like `origin`, `referer`, `host`, `user-agent` or `x-forwarded-*`).
- Unresolved guarded helpers (such as `getSession()` or `getCurrentUser()` imported from a monorepo package like `@repo/auth` or a 2-hop helper) are reported at `medium` so they do not fail CI at the default `--fail-on high` threshold.
- Lowered to `medium` (with a note) when an unknown helper is awaited and the route answers `401` or `Unauthorized` before the paid call, such as `const user = await getUserFromRequest(req); if (!user) return ...`, or when an awaited helper throws in the same way. Checking only that a header, cookie or body field is present stays `critical`.
- Lowered to `medium` (with a note) when a rate limit result is checked and blocks the request before the paid call. A limiter whose result is ignored stays `critical`.
- Lowered to `medium` (with a note) for login, signup, password reset, verification, welcome and newsletter emails, since these usually can't require a login. Routes where the caller writes the email content stay `critical`.
- Bare Supabase `getSession()` is not accepted because Supabase documents that server code should not trust it.
- Next.js 16 `proxy.ts` and `middleware.ts` are detected and noted on unauthenticated route findings so you can check whether they protect the route without lowering severity since many only refresh sessions.
- Risk: unauthenticated callers or bots can hit paid AI or email endpoints directly and run up charges.
- Fix: require verified auth (or a webhook/cron signature) and return `401` or `403` before calling the paid provider.

### 13. `api/client-chosen-model` (`high`)

AI model name comes from client input without an allowlist.

- Flags when: a request body field or Server Action argument (`model`, `modelId`, etc.) is passed straight into OpenAI, Anthropic, or Vercel AI SDK calls (`generateText`, `streamText`, `chat.completions.create`, `messages.create`) without checking it against a server-side allowlist (array `.includes(...)`, `Set.has(...)`, `switch`, Zod `z.enum(...)`, or lookup map).
- Safe pattern: hardcode the model on the server or validate it against an explicit allowlist/enum tied to the user's plan.
- Risk: callers can swap a cheap default model for the most expensive one on the account.
- Fix: validate `model` against a server-side allowlist (for example `z.enum([...])`) or hardcode it on the server.

### 14. `api/open-email-relay` (`high`)

Email route lets caller control both recipient and content.

- Flags when: a Route Handler or Server Action calling `resend.emails.send(...)` (or the Resend HTTP API) takes both recipient (`to`) and message content (`html`, `text`, `body`, or `subject`) from request input without verified auth or a server-side recipient allowlist.
- Safe pattern: keep either `to` fixed/server-derived (such as a support inbox or the authenticated user's verified email) or render message content from a fixed server template.
- Risk: attackers can use your Resend account and domain reputation for spam or phishing and run up overage charges.
- Fix: hardcode either the recipient or the template and add auth, CAPTCHA, or rate limiting on public forms.

### 15. `keys/secret-exposed-to-client` (`critical`)

Secret key prefixed with `NEXT_PUBLIC_` or hardcoded in source code.

- Flags when: a sensitive key name (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `RESEND_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_SECRET_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `TWILIO_AUTH_TOKEN`) is prefixed with `NEXT_PUBLIC_`, or a full-length literal provider key appears in client or server source code (`sk-proj-...`, `sk-ant-...`, `sk_live_...`, `rk_live_...`, `whsec_...`, Supabase `sb_secret_...` and `re_[A-Za-z0-9_]{32,}` in key/Resend context).
- Ignored: bare `re_` prefixes (which match Stripe refund IDs like `re_1N2x...`) and non-public `process.env.OPENAI_API_KEY` in `"use client"` files (Next.js strips non-`NEXT_PUBLIC_` env vars from browser bundles).
- Test files (`*.test.*`, `*.spec.*`, `__tests__/`): `whsec_...` values are ignored because webhook tests need one to sign fixtures. Other full length keys are reported at `medium`.
- Safe pattern: server-only `process.env.<KEY>` without `NEXT_PUBLIC_`.
- Risk: `NEXT_PUBLIC_` env vars and literal keys in client modules are bundled straight into browser JavaScript.
- Fix: remove the `NEXT_PUBLIC_` prefix, keep SDK calls on the server and rotate any key that was ever committed or deployed.

## Route inventory and spend-limit footer (non-failing)

- Paid API route inventory: lists detected paid API routes and notes that rate limits in a WAF (such as Cloudflare), provider dashboard, or credit system cannot be verified statically.
- Spend-limit reminder: prints a short 2-line footer recommending hard org/project spend limits where supported (OpenAI returns `429` once crossed, after a brief propagation delay) and prepaid balances or low auto-reload caps on providers that rely on soft alerts.

## Out of v1

- `api/paid-route-no-limit` (kept as the non-failing route inventory note)
- `ai/no-output-token-limit` and `ai/no-input-size-limit` (noisy on chat routes)
- `@google/genai`, Replicate, OpenAI transcription (`audio.transcriptions.create`), legacy `openai` v3 (`createChatCompletion`) and Vercel AI SDK 6 agents
- Next.js Pages Router (`pages/api/**`), Hono, tRPC, Express and Fastify
- Python (FastAPI, Flask), LemonSqueezy, Paddle, Twilio and SendGrid packs
- Optional BYO-LLM explainer (deferred until prompt injection, redaction limits and untrusted config URLs are threat-modeled)
