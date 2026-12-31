import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import type { Finding } from "../src/core/types.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

function scan(files: Record<string, string>): Finding[] {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-plan-"));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(dir, relPath);
      mkdirSync(dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, content, "utf8");
    }
    return scanProject(dir, V1_RULE_IMPLEMENTATIONS).findings;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const PLAN_RULE = "billing/plan-from-client";

function planSeverities(source: string, path = "app/api/plan/route.ts", extra: Record<string, string> = {}): string[] {
  return scan({ [path]: source, ...extra })
    .filter((f) => f.ruleId === PLAN_RULE)
    .map((f) => f.severity);
}

const USER = `
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("no", { status: 401 });
`;
const post = (body: string, before = ""): string => `
  ${before}
  export async function POST(req: Request) {
    ${body}
    return Response.json({ ok: true });
  }
`;

describe("Rule 11: billing/plan-from-client", () => {
  const vulnerable: Record<string, string> = {
    "supabase self upgrade": post(`${USER}
      const { plan } = await req.json();
      await supabase.from("profiles").update({ plan }).eq("id", user.id);`),
    "allowlist check that still accepts paid plans": post(`${USER}
      const { tier } = await req.json();
      if (!["free", "plus", "pro"].includes(tier)) return new Response("bad", { status: 400 });
      await supabase.from("profiles").update({ subscription_tier: tier }).eq("user_id", user.id);`),
    "fallback value": post(`${USER}
      const body = await req.json();
      const tier = body.tier || "pro";
      await supabase.from("users").update({ subscription_tier: tier }).eq("id", user.id);`),
    "prisma with a renamed field": post(`
      const session = await auth();
      if (!session) return new Response("no", { status: 401 });
      const { newPlan } = await req.json();
      await prisma.user.update({ where: { id: session.user.id }, data: { plan: newPlan.toUpperCase() } });`),
    "drizzle": post(`
      const session = await auth();
      if (!session) return new Response("no", { status: 401 });
      const { plan } = await req.json();
      await db.update(users).set({ plan }).where(eq(users.id, session.user.id));`),
    "payload variable and conditional spread": post(`${USER}
      const { plan, name } = await req.json();
      const updates = { name, ...(plan && { plan }) };
      await supabase.from("profiles").update(updates).eq("id", user.id);`),
    "no auth, caller picks the user too": post(`
      const { userId, subscriptionTier } = await req.json();
      await supabaseAdmin.from("user_profiles").update({ subscription_tier: subscriptionTier }).eq("auth_user_id", userId);`),
    "missing admin client is not an admin check": post(`
      if (!supabaseAdmin) return new Response("no db", { status: 500 });
      const { plan } = await req.json();
      const admin = createAdminClient();
      await supabaseAdmin.from("users").update({ plan }).eq("id", "x");`),
    "admin role taken from the request": post(`
      const { plan, role } = await req.json();
      if (role !== "admin") return new Response("no", { status: 403 });
      await prisma.user.update({ where: { id: "x" }, data: { plan } });`),
    "admin flag taken from the request": post(`
      const { plan, isAdmin } = await req.json();
      if (!isAdmin) return new Response("no", { status: 403 });
      await prisma.user.update({ where: { id: "x" }, data: { plan } });`),
  };
  for (const [name, source] of Object.entries(vulnerable)) {
    it(`flags as critical: ${name}`, () => {
      assert.deepEqual(planSeverities(source), ["critical"]);
    });
  }

  it("flags a server action argument", () => {
    const src = `"use server";
      export async function upgrade(plan: string) {
        const session = await auth();
        if (!session) throw new Error("no");
        await prisma.user.update({ where: { id: session.user.id }, data: { plan } });
      }`;
    assert.deepEqual(planSeverities(src, "app/actions.ts"), ["critical"]);
  });

  const safe: Record<string, string> = {
    "known admin helper": post(`
      await requireAdmin();
      const { userId, plan } = await req.json();
      await prisma.user.update({ where: { id: userId }, data: { plan } });`),
    "custom admin helper in an exiting guard": post(`
      const { userId } = await auth();
      if (!isAdminClerkId(userId)) return new Response("no", { status: 403 });
      const { plan } = await req.json();
      await prisma.user.update({ where: { id: "x" }, data: { plan } });`),
    "admin email allowlist": post(`${USER}
      if (!ADMIN_EMAILS.includes(user.email)) return new Response("no", { status: 403 });
      const { id, plan } = await req.json();
      await supabase.from("users").update({ plan }).eq("id", id);`),
    "super admin role": post(`
      const session = await getServerSession(authOptions);
      if (session?.user?.role !== "SuperAdmin") return new Response("no", { status: 403 });
      const { id, plan } = await req.json();
      await User.findByIdAndUpdate(id, { subscriptionPlan: plan });`),
    "admin session or an internal API key": post(`
      const isApiCall = req.headers.get("x-api-key") === process.env.INVITE_API_KEY;
      if (!isApiCall) {
        const session = await auth();
        if (!session?.user || session.user.tier !== "admin") return new Response("no", { status: 403 });
      }
      const { id, tier } = await req.json();
      await prisma.user.update({ where: { id }, data: { tier } });`),
    "server-side plan lookup": post(`${USER}
      const { planId } = await req.json();
      const plan = PLANS[planId];
      await supabase.from("profiles").update({ plan: plan.name }).eq("id", user.id);`),
    "plan from the Stripe session": post(`${USER}
      const { sessionId } = await req.json();
      const session = await stripe.checkout.sessions.retrieve(sessionId);
      if (session.payment_status === "unpaid") return new Response("no", { status: 402 });
      await supabase.from("profiles").update({ plan: session.metadata.plan }).eq("id", user.id);`),
    "plan change billed through Stripe": post(`${USER}
      const { plan } = await req.json();
      await stripe.subscriptions.update(user.subId, { items: [{ id: user.itemId, price: PRICES[plan] }] });
      await supabase.from("profiles").update({ plan }).eq("id", user.id);`),
    "downgrade to free only": post(`${USER}
      const { plan } = await req.json();
      if (plan !== "free") return new Response("use checkout", { status: 400 });
      await supabase.from("profiles").update({ plan }).eq("id", user.id);`),
    "free-only branch": post(`${USER}
      const { plan } = await req.json();
      if (plan === "free") {
        await supabase.from("users").update({ subscription_tier: plan }).eq("id", user.id);
      }`),
    "downgrades only": post(`${USER}
      const newTier = (await req.json()).tier;
      if (TIER_RANK[newTier] > TIER_RANK[profile.tier]) return new Response("use checkout", { status: 400 });
      await supabase.from("profiles").update({ subscription_tier: newTier }).eq("id", user.id);`),
    "unrelated tables": post(`${USER}
      const { plan, tier } = await req.json();
      await supabase.from("workouts").update({ plan }).eq("user_id", user.id);
      await prisma.studyPlan.update({ where: { userId: user.id }, data: { plan, tier } });`),
    "plan used only as a filter": post(`${USER}
      const { plan } = await req.json();
      await prisma.user.updateMany({ where: { plan }, data: { notified: true } });`),
    "pending selection": post(`${USER}
      const { plan } = await req.json();
      await supabase.from("subscriptions").upsert({ user_id: user.id, plan, status: "pending" });`),
    "development-only route": post(`
      if (process.env.NODE_ENV === "production") return new Response("no", { status: 404 });
      const { plan } = await req.json();
      await prisma.user.update({ where: { id: "x" }, data: { plan } });`),
    "internal route with a secret header": post(`
      if (req.headers.get("x-internal-key") !== process.env.INTERNAL_API_KEY) return new Response("no", { status: 401 });
      const { userId, plan } = await req.json();
      await prisma.user.update({ where: { id: userId }, data: { plan } });`),
  };
  for (const [name, source] of Object.entries(safe)) {
    it(`does not flag: ${name}`, () => {
      assert.deepEqual(planSeverities(source), []);
    });
  }

  it("reports medium with a note for an unrecognized permission check", () => {
    const res = scan({
      "app/api/plan/route.ts": post(`
        await requireFounder();
        const { userId, tier } = await req.json();
        await supabase.from("profiles").update({ subscription_tier: tier }).eq("user_id", userId);`),
    }).filter((f) => f.ruleId === PLAN_RULE);
    assert.deepEqual(res.map((f) => f.severity), ["medium"]);
    assert.match(res[0]?.note ?? "", /permission check/);
  });

  it("reports medium when only an owner flag or role is checked", () => {
    const withGuard = (guard: string): string[] =>
      planSeverities(post(`${USER}
        const { tier } = await req.json();
        if (${guard}) return new Response("no", { status: 403 });
        await supabase.from("profiles").update({ subscription_tier: tier }).eq("id", user.id);`));
    assert.deepEqual(withGuard("!profile?.is_owner"), ["medium"]);
    assert.deepEqual(withGuard('member.role !== "OWNER"'), ["medium"]);
    // Owning the record does not make someone staff.
    assert.deepEqual(withGuard("org.ownerId !== user.id"), ["critical"]);
  });

  it("reports medium when paid plans are blocked under a condition", () => {
    const withGuard = (guard: string): string[] =>
      planSeverities(post(`${USER}
        const body = await req.json();
        if (${guard}) return new Response("use checkout", { status: 402 });
        await prisma.organization.update({ where: { id: org.id }, data: { plan: body.plan } });`));
    assert.deepEqual(withGuard('paymentsConfigured(cfg) && body.plan !== "free"'), ["medium"]);
    assert.deepEqual(withGuard('body.plan !== "free" && !hasPaid'), ["medium"]);
    // An allowlist that starts with "free" still accepts paid plans.
    assert.deepEqual(withGuard('body.plan !== "free" && body.plan !== "pro"'), ["critical"]);
    assert.deepEqual(withGuard('body.plan !== "free" && !["plus", "pro"].includes(body.plan)'), ["critical"]);
  });

  it("stays critical when a rank check only blocks downgrades", () => {
    const src = post(`${USER}
      const { tier } = await req.json();
      if (TIER_RANK[tier] < TIER_RANK[profile.tier]) return new Response("no", { status: 400 });
      await supabase.from("profiles").update({ subscription_tier: tier }).eq("id", user.id);`);
    assert.deepEqual(planSeverities(src), ["critical"]);
  });

  it("reports medium when a payment is verified but the plan still comes from the request", () => {
    const res = scan({
      "app/api/verify/route.ts": post(`${USER}
        const { orderId, paymentId, signature, plan } = await req.json();
        const expected = crypto.createHmac("sha256", process.env.RAZORPAY_KEY_SECRET!).update(orderId + "|" + paymentId).digest("hex");
        if (expected !== signature) return new Response("no", { status: 400 });
        await supabase.from("profiles").update({ plan }).eq("id", user.id);`),
    }).filter((f) => f.ruleId === PLAN_RULE);
    assert.deepEqual(res.map((f) => f.severity), ["medium"]);
    assert.match(res[0]?.note ?? "", /paid for/);
  });
});

function authSeverities(files: Record<string, string>): string[] {
  return scan(files)
    .filter((f) => f.ruleId === "api/paid-route-no-auth")
    .map((f) => f.severity);
}

const AI = `
  import { streamText } from "ai";
  import { Ratelimit } from "@upstash/ratelimit";
  const ratelimit = new Ratelimit({ redis, limiter: Ratelimit.slidingWindow(5, "1 d") });
`;
const STREAM = `return streamText({ model: "openai/gpt-5-mini", messages: [] }).toTextStreamResponse();`;

describe("api/paid-route-no-auth: enforced rate limits", () => {
  const enforced: Record<string, string> = {
    "destructured success": `const { success } = await ratelimit.limit("ip"); if (!success) return new Response("slow down", { status: 429 });`,
    "result object": `const rl = await ratelimit.limit("ip"); if (!rl.success) { return new Response("slow down", { status: 429 }); }`,
    "only when configured": `if (process.env.KV_URL) { const { success } = await ratelimit.limit("ip"); if (!success) return new Response("slow down", { status: 429 }); }`,
    "custom helper": `if (await isRateLimited(req)) return new Response("slow down", { status: 429 });`,
  };
  for (const [name, guard] of Object.entries(enforced)) {
    it(`reports medium: ${name}`, () => {
      assert.deepEqual(authSeverities({ "app/api/chat/route.ts": `${AI} export async function POST(req: Request) { ${guard} ${STREAM} }` }), ["medium"]);
    });
  }

  const notEnforced: Record<string, string> = {
    "ignored result": `await ratelimit.limit("ip");`,
    "result only logged": `const { success } = await ratelimit.limit("ip"); if (!success) console.log("limited");`,
    "exits when allowed instead of blocked": `const { success } = await ratelimit.limit("ip"); if (success) return new Response("ok");`,
    "database limit": `const rows = await db.select().from(posts).limit(10); if (!rows) return new Response("none");`,
    "no limiter": ``,
  };
  for (const [name, guard] of Object.entries(notEnforced)) {
    it(`stays critical: ${name}`, () => {
      assert.deepEqual(authSeverities({ "app/api/chat/route.ts": `${AI} export async function POST(req: Request) { ${guard} ${STREAM} }` }), ["critical"]);
    });
  }

  it("stays critical when the limit runs after the paid call", () => {
    const src = `${AI} export async function POST(req: Request) {
      const out = streamText({ model: "openai/gpt-5-mini", messages: [] });
      const { success } = await ratelimit.limit("ip");
      if (!success) return new Response("slow down", { status: 429 });
      return out.toTextStreamResponse();
    }`;
    assert.deepEqual(authSeverities({ "app/api/chat/route.ts": src }), ["critical"]);
  });
});

const RESEND = `import { Resend } from "resend"; const resend = new Resend(process.env.RESEND_API_KEY);`;

describe("api/paid-route-no-auth: account and newsletter emails", () => {
  it("reports medium for a password reset route", () => {
    const src = `${RESEND} export async function POST(req: Request) {
      const { email } = await req.json();
      await resend.emails.send({ from: "a@b.co", to: email, subject: "Reset your password", react: ResetEmail({ link }) });
      return Response.json({});
    }`;
    assert.deepEqual(authSeverities({ "app/api/auth/reset-password/route.ts": src }), ["medium"]);
  });

  it("reports medium for a register action using an imported mail helper", () => {
    assert.deepEqual(
      authSeverities({
        "actions/register.ts": `"use server"; import { sendVerificationEmail } from "../lib/mail";
          export async function register(values: { email: string }) { await sendVerificationEmail(values.email, "t"); }`,
        "lib/mail.ts": `${RESEND} export async function sendVerificationEmail(email: string, token: string) {
          await resend.emails.send({ from: "a@b.co", to: email, subject: "Confirm", react: VerifyEmail({ token }) }); }`,
      }),
      ["medium"],
    );
  });

  it("stays critical when the caller controls the content", () => {
    const src = `${RESEND} export async function POST(req: Request) {
      const { email, subject, html } = await req.json();
      await resend.emails.send({ from: "a@b.co", to: email, subject, html });
      return Response.json({});
    }`;
    assert.deepEqual(authSeverities({ "app/api/newsletter/route.ts": src }), ["critical"]);
  });

  it("stays critical for other emails and for AI calls in an account route", () => {
    const mail = `${RESEND} export async function POST(req: Request) {
      const { id } = await req.json();
      await resend.emails.send({ from: "a@b.co", to: await ownerOf(id), subject: "Approved", react: Approved() });
      return Response.json({});
    }`;
    assert.deepEqual(authSeverities({ "app/api/send-approval/route.ts": mail }), ["critical"]);
    assert.deepEqual(
      authSeverities({ "app/api/welcome/route.ts": `${AI} export async function POST(req: Request) { ${STREAM} }` }),
      ["critical"],
    );
  });
});

describe("keys/secret-exposed-to-client: test files", () => {
  const whsec = `whsec_${"MfKQ9r8GKYqrTwjU".repeat(2)}`;
  const live = `sk_live_${"a1B2c3D4".repeat(4)}`;
  const keys = (files: Record<string, string>): string[] =>
    scan(files).filter((f) => f.ruleId === "keys/secret-exposed-to-client").map((f) => f.severity);

  it("ignores webhook signing secrets in test files only", () => {
    assert.deepEqual(keys({ "lib/hook.test.ts": `const s = "${whsec}";`, "__tests__/hook.ts": `const s = "${whsec}";` }), []);
    assert.deepEqual(keys({ "lib/hook.ts": `const s = "${whsec}";` }), ["critical"]);
    assert.deepEqual(keys({ "lib/latest.ts": `const s = "${whsec}";` }), ["critical"]);
  });

  it("lowers other full-length keys in test files to medium instead of hiding them", () => {
    assert.deepEqual(keys({ "lib/pay.spec.ts": `const s = "${live}";` }), ["medium"]);
  });
});

describe("client input read with req.json().catch(...)", () => {
  const ids = (source: string): string[] => scan({ "app/api/x/route.ts": source }).map((f) => f.ruleId);
  const LOGIN = `const session = await auth(); if (!session) return new Response("no", { status: 401 });`;

  const vulnerable: Record<string, [string, string]> = {
    "variable then field": [
      PLAN_RULE,
      `${LOGIN} const body = await req.json().catch(() => null);
       await prisma.user.update({ where: { id: session.user.id }, data: { plan: body.plan } });`,
    ],
    "destructured": [
      PLAN_RULE,
      `${LOGIN} const { plan } = await req.json().catch(() => ({}));
       await prisma.user.update({ where: { id: session.user.id }, data: { plan } });`,
    ],
    "assigned later with a cast": [
      PLAN_RULE,
      `${LOGIN} let body; body = (await req.json().catch(() => ({}))) as { plan: string };
       await prisma.user.update({ where: { id: session.user.id }, data: { plan: body.plan } });`,
    ],
    "schema parse": [
      PLAN_RULE,
      `${LOGIN} const parsed = schema.safeParse(await req.json().catch(() => null));
       if (!parsed.success) return new Response("bad", { status: 400 });
       await prisma.user.update({ where: { id: session.user.id }, data: { plan: parsed.data.plan } });`,
    ],
    "checkout amount": [
      "billing/price-from-client",
      `${LOGIN} const { amount } = await req.json().catch(() => ({}));
       await stripe.paymentIntents.create({ amount, currency: "usd" });`,
    ],
    "customer ID": [
      "billing/client-supplied-id",
      `${LOGIN} const body = await req.json().catch(() => ({}));
       await stripe.billingPortal.sessions.create({ customer: body.customerId });`,
    ],
    "model name": [
      "api/client-chosen-model",
      `${LOGIN} const { model } = await req.json().catch(() => ({}));
       return streamText({ model: openai(model), messages: [] }).toTextStreamResponse();`,
    ],
  };
  for (const [name, [ruleId, body]] of Object.entries(vulnerable)) {
    it(`flags ${ruleId}: ${name}`, () => {
      const source = post(body, `import { streamText } from "ai"; import { openai } from "@ai-sdk/openai";`);
      assert.deepEqual(ids(source), [ruleId]);
      // Same result as without `.catch()`.
      assert.deepEqual(ids(source.replace(/\.catch\(\(\) => (null|\(\{\}\))\)/, "")), [ruleId]);
    });
  }

  const safe: Record<string, string> = {
    "server-side price lookup": `const { planId } = await req.json().catch(() => ({}));
      await stripe.paymentIntents.create({ amount: PLANS[planId].amount, currency: "usd" });`,
    "response from another server": `const data = await res.json().catch(() => null);
      await prisma.user.update({ where: { id: session.user.id }, data: { plan: data.plan } });`,
    "catch on a database call": `const row = await db.orders.find(session.user.id).catch(() => null);
      await prisma.user.update({ where: { id: session.user.id }, data: { plan: row.plan } });`,
  };
  for (const [name, body] of Object.entries(safe)) {
    it(`does not flag: ${name}`, () => {
      assert.deepEqual(ids(post(`${LOGIN} ${body}`)), []);
    });
  }
});

describe("Rule 7: donation and tip checkouts", () => {
  const PRICE_RULE = "billing/price-from-client";
  const price = (source: string, path: string): string[] =>
    scan({ [path]: source })
      .filter((f) => f.ruleId === PRICE_RULE)
      .map((f) => `${f.severity}${f.note ? " with note" : ""}`);
  const LOWERED = ["medium with note"];

  const item = (name: string, amount = "body.amount * 100"): string =>
    `{ price_data: { currency: "usd", product_data: { name: ${name} }, unit_amount: ${amount} }, quantity: 1 }`;
  const checkout = (items: string, extra = ""): string =>
    post(`const body = await req.json();
      const session = await stripe.checkout.sessions.create({ mode: "payment", line_items: [${items}], ${extra} });`);
  const plain = checkout(item(`"Payment"`));
  const SHOP = "app/api/checkout/route.ts";

  const lowered: Record<string, [string, string]> = {
    "donate route": [plain, "app/api/donate/route.ts"],
    "donation word in a longer segment": [plain, "src/app/api/stripe/create-donation-session/route.ts"],
    "tip route": [plain, "app/api/appointments/[id]/tip/checkout/route.ts"],
    "tips route": [plain, "app/api/tips/checkout/route.ts"],
    "donate button": [checkout(item(`"Payment"`), `submit_type: "donate"`), SHOP],
    "donation metadata": [checkout(item(`"Payment"`), `metadata: { type: "one_time_donation" }`), SHOP],
    "tip metadata": [checkout(item(`"Payment"`), `metadata: { kind: "tip" }`), SHOP],
    "donation product name": [checkout(item("`Donation to ${charity.name}`")), SHOP],
    "product name ending in donation": [checkout(item(`"Monthly Donation"`)), SHOP],
    "tip product name": [checkout(item("`Tip for ${artist.name}`")), SHOP],
    "amount repeated in metadata": [
      checkout(item(`"Donation"`), "metadata: { amount: body.amount }"),
      SHOP,
    ],
    "payment intent description": [
      post(`const { amount } = await req.json();
        await stripe.paymentIntents.create({ amount, currency: "usd", description: "Donation to the shelter" });`),
      SHOP,
    ],
    "server action name": [
      `"use server";
        export async function createDonationCheckout(amount: number) {
          await stripe.paymentIntents.create({ amount, currency: "usd" });
        }`,
      "app/actions/payments.ts",
    ],
  };
  for (const [name, [source, path]] of Object.entries(lowered)) {
    it(`lowers to medium: ${name}`, () => assert.deepEqual(price(source, path), LOWERED));
  }

  const critical: Record<string, [string, string]> = {
    "normal checkout": [plain, SHOP],
    "project folder named after donations": [plain, "donations/app/api/checkout/route.ts"],
    "credits sold on a tips route": [plain, "app/api/checkout/tips-credits/route.ts"],
    "credits in metadata": [checkout(item(`"Donation"`), "metadata: { credits: body.credits }"), "app/api/donate/route.ts"],
    "plan in metadata": [checkout(item(`"Payment"`), `metadata: { type: "donation", planId: "pro" }`), SHOP],
    "product that mentions donations": [
      checkout(`{ price_data: { currency: "usd", product_data: { name: "T-shirt", description: "Includes a donation to charity" }, unit_amount: body.amount } }`),
      SHOP,
    ],
    "product named after a donation": [checkout(item(`"Donation T-shirt"`)), SHOP],
    "guide with tips": [checkout(item(`"10 tips for investors"`)), SHOP],
    "type chosen by the client": [checkout(item(`"Payment"`), "metadata: { type: body.type }"), SHOP],
    "donation line before a product line": [
      checkout(`${item(`"Donation"`, "body.donationAmount")}, ${item(`"T-shirt"`, "body.price")}`),
      SHOP,
    ],
    "client discount on a donate route": [
      post(`const { discount } = await req.json();
        await stripe.coupons.create({ percent_off: discount, duration: "once" });`),
      "app/api/donate/route.ts",
    ],
    "credit grant on a donate route": [
      post(`const { amount } = await req.json();
        await supabase.from("credits").insert({ user_id: user.id, amount });`),
      "app/api/donate/route.ts",
    ],
  };
  for (const [name, [source, path]] of Object.entries(critical)) {
    it(`stays critical: ${name}`, () => assert.deepEqual(price(source, path), ["critical"]));
  }

  it("does not flag a donation with fixed amounts", () => {
    const source = checkout(item(`"Donation"`, "AMOUNTS[body.option]"));
    assert.deepEqual(price(source, "app/api/donate/route.ts"), []);
  });
});

describe("Rule 12: 401 checks with an unknown auth helper", () => {
  const AUTH_RULE = "api/paid-route-no-auth";
  const IMPORTS = `import { streamText } from "ai"; import { openai } from "@ai-sdk/openai"; import { lookup } from "@acme/server";`;
  const AI = `return streamText({ model: openai("gpt-4o"), prompt: "hi" }).toTextStreamResponse();`;
  const DENY = `return new Response("no", { status: 401 });`;
  const route = (body: string, before = ""): string => post(body, `${IMPORTS} ${before}`);
  const severities = (source: string, extra: Record<string, string> = {}): string[] =>
    scan({ "app/api/chat/route.ts": source, ...extra })
      .filter((f) => f.ruleId === AUTH_RULE)
      .map((f) => f.severity);

  const lowered: Record<string, string> = {
    "result of an unknown helper": route(`const user = await db.auth.getUserFromRequest(req); if (!user) ${DENY} ${AI}`),
    "helper result with catch": route(`const user = await lookup(req).catch(() => null); if (!user) ${DENY} ${AI}`),
    "guard inside try": route(`try { const me = await lookup(req); if (!me) { ${DENY} } ${AI} } catch { return new Response("x", { status: 500 }); }`),
    "field of the result": route(`const { ok } = await lookup(req.headers.get("x-api-key")); if (!ok) ${DENY} ${AI}`),
    "id taken from the result": route(`const me = await lookup(req); const userId = me?.id; if (!userId) ${DENY} ${AI}`),
    "row taken from a query": route(
      `const result = await db.query("select * from users where api_key = $1", [req.headers.get("x-api-key")]); const user = result.rows[0]; if (!user) ${DENY} ${AI}`,
    ),
    "call inside the condition": route(`if (!(await lookup(req))) ${DENY} ${AI}`),
    "error text without a status": route(`const me = await lookup(req); if (!me) return Response.json({ error: "Unauthorized" }); ${AI}`),
    "same-file helper that throws": route(
      `await requireStaff(); ${AI}`,
      `async function requireStaff() { const user = await getCurrentUser(); if (!user) throw new Error("Geen toegang"); return user; }`,
    ),
  };
  for (const [name, source] of Object.entries(lowered)) {
    it(`lowers to medium: ${name}`, () => assert.deepEqual(severities(source), ["medium"]));
  }

  it("lowers to medium: imported helper that throws", () => {
    const source = post(`await requireStaff(); ${AI}`, `${IMPORTS} import { requireStaff } from "../../../lib/staff";`);
    const helper = `export async function requireStaff() { const me = await lookup(); if (!me) throw new Error("Unauthorized"); return me; }`;
    assert.deepEqual(severities(source, { "lib/staff.ts": helper }), ["medium"]);
  });

  const critical: Record<string, string> = {
    "no check": route(AI),
    "header that is only present": route(`const token = req.headers.get("x-token"); if (!token) ${DENY} ${AI}`),
    "header read through next/headers": route(`const h = await headers(); const token = h.get("x-token"); if (!token) ${DENY} ${AI}`),
    "cookie that is only present": route(`const token = (await cookies()).get("sid")?.value; if (!token) ${DENY} ${AI}`),
    "user ID from the body": route(`const { userId } = await req.json(); if (!userId) ${DENY} ${AI}`),
    "user ID from a body read with catch": route(
      `const body = await req.json().catch(() => ({})); const userId = body?.userId || null; if (!userId) ${DENY} ${AI}`,
    ),
    "missing server key after an unrelated request": route(
      `const response = await fetch("https://example.com/status"); const label = "response key"; const key = label.length ? "" : undefined;
       const apiKey = key || process.env.OPENAI_API_KEY; if (!apiKey) ${DENY} ${AI}`,
    ),
    "401 for invalid fields": route(
      `const { success } = await lookup(req); const values = await req.json(); if (!schema.safeParse(values).success) ${DENY} ${AI}`,
    ),
    "lookup by an ID from the body": route(
      `const { userId } = await req.json(); const user = await prisma.user.findUnique({ where: { id: userId } }); if (!user) ${DENY} ${AI}`,
    ),
    "result that is never checked": route(`const user = await lookup(req); ${AI}`),
    "check that only logs": route(`const user = await lookup(req); if (!user) console.log("Unauthorized"); ${AI}`),
    "check for something else": route(`const chat = await lookup(req); if (!chat) return new Response("no", { status: 404 }); ${AI}`),
    "check after the paid call": route(
      `const result = streamText({ model: openai("gpt-4o"), prompt: "hi" }); const user = await lookup(req); if (!user) ${DENY} return result.toTextStreamResponse();`,
    ),
    "check behind another condition": route(`if (process.env.STRICT) { const user = await lookup(req); if (!user) ${DENY} } ${AI}`),
    "supabase getSession": route(
      `const { data: { session } } = await supabase.auth.getSession(); if (!session) ${DENY} ${AI}`,
    ),
    "helper that never rejects": route(
      `await loadStaff(); ${AI}`,
      `async function loadStaff() { const user = await getCurrentUser(); return user; }`,
    ),
  };
  for (const [name, source] of Object.entries(critical)) {
    it(`stays critical: ${name}`, () => assert.deepEqual(severities(source), ["critical"]));
  }
});

describe("Card-only checkouts on Stripe SDK v23", () => {
  const severities = (options: string, second = ""): string[] =>
    scan({
      "app/api/checkout/route.ts": post(
        `const session = await stripe.checkout.sessions.create({ mode: "payment", ${options} line_items: [{ price: "price_1", quantity: 1 }] }); ${second}`,
      ),
      "app/api/webhooks/stripe/route.ts": post(`
        const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature")!, secret);
        if (event.type === "checkout.session.completed") {
          const s = event.data.object;
          await db.order.update({ where: { stripeSessionId: s.id }, data: { status: "paid" } });
        }`),
    })
      .filter((f) => f.ruleId === "stripe/fulfill-unpaid-order")
      .map((f) => f.severity);

  it("lowers allowed_payment_method_types card only", () =>
    assert.deepEqual(severities(`allowed_payment_method_types: ["card"],`), ["medium"]));
  it("keeps lowering payment_method_types card only", () =>
    assert.deepEqual(severities(`payment_method_types: ["card"],`), ["medium"]));

  const critical: Record<string, [string, string?]> = {
    "a delayed method is allowed": [`allowed_payment_method_types: ["card", "sepa_debit"],`],
    "both names are set and one allows more": [
      `payment_method_types: ["card", "us_bank_account"], allowed_payment_method_types: ["card"],`,
    ],
    "excluded methods only": [`excluded_payment_method_types: ["card"],`],
    "another checkout is not limited": [
      `allowed_payment_method_types: ["card"],`,
      `await stripe.checkout.sessions.create({ mode: "payment" });`,
    ],
  };
  for (const [name, [options, second]] of Object.entries(critical)) {
    it(`stays critical when ${name}`, () => assert.deepEqual(severities(options, second), ["critical"]));
  }
});
