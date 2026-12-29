import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

function scanAll(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-review3-"));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(dir, relPath);
      mkdirSync(dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, content, "utf8");
    }
    return scanProject(dir, V1_RULE_IMPLEMENTATIONS);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("REVIEW-3 blocker 1: auth helpers returning user and Auth0 v4", () => {
  it("accepts imported, cached, same-file, and one-line arrow auth helpers when route checks result", () => {
    const res = scanAll({
      "lib/session-nextauth.ts": `
        export async function getCurrentUser() {
          const session = await getServerSession(authOptions);
          return session?.user;
        }
      `,
      "lib/session-supabase.ts": `
        export async function getSupabaseUser() {
          const { data: { user } } = await supabase.auth.getUser();
          return user;
        }
      `,
      "lib/session-authjs.ts": `
        export async function getAuthJsUser() {
          const session = await auth();
          return session?.user;
        }
      `,
      "lib/session-cached.ts": `
        import { cache } from "react";
        export const getCachedUser = cache(async () => {
          const session = await auth();
          return session?.user;
        });
      `,
      "lib/session-arrow.ts": `
        export const getArrowUser = async () => (await auth())?.user ?? null;
      `,
      "lib/auth0.ts": `
        export const auth0 = { getSession: async () => null };
      `,
      "app/api/a/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getCurrentUser } from "@/lib/session-nextauth";
        export async function POST(req: Request) {
          const user = await getCurrentUser();
          if (!user) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/b/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getSupabaseUser } from "@/lib/session-supabase";
        export async function POST(req: Request) {
          const user = await getSupabaseUser();
          if (!user) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/c/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getAuthJsUser } from "@/lib/session-authjs";
        export async function POST(req: Request) {
          const user = await getAuthJsUser();
          if (!user) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/d/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getCachedUser } from "@/lib/session-cached";
        export async function POST(req: Request) {
          const user = await getCachedUser();
          if (!user) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/e/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getArrowUser } from "@/lib/session-arrow";
        export async function POST(req: Request) {
          const user = await getArrowUser();
          if (!user) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/f/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        async function localUser() {
          const session = await auth();
          return session?.user;
        }
        export async function POST(req: Request) {
          const user = await localUser();
          if (!user) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/g/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { auth0 } from "@/lib/auth0";
        export async function POST(req: Request) {
          const session = await auth0.getSession();
          if (!session) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags a route that ignores the returned user from an auth helper", () => {
    const res = scanAll({
      "lib/session.ts": `
        export async function getCurrentUser() {
          const session = await getServerSession(authOptions);
          return session?.user;
        }
      `,
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getCurrentUser } from "@/lib/session";
        export async function POST(req: Request) {
          await getCurrentUser();
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "api/paid-route-no-auth");
    assert.equal(res.findings[0]?.severity, "critical");
  });
});

describe("REVIEW-3 blocker 2: server-side prices vs client prices", () => {
  it("allows server map reduce totals and quantity multiplied by server prices", () => {
    const res = scanAll({
      "app/api/map-reduce/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PRICES: Record<string, { price: number }> = { pro: { price: 2000 } };
        export async function POST(req: Request) {
          const { items } = await req.json();
          const total = items.reduce((s: number, i: any) => s + PRICES[i.id].price * i.quantity, 0);
          await stripe.paymentIntents.create({ amount: total, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/qty-const/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PRICE_CENTS = 1500;
        export async function POST(req: Request) {
          const { quantity } = await req.json();
          await stripe.paymentIntents.create({ amount: quantity * PRICE_CENTS, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/seats-plan/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PLANS: Record<string, { price: number }> = { team: { price: 1000 } };
        export async function POST(req: Request) {
          const { plan, seats } = await req.json();
          await stripe.paymentIntents.create({ amount: PLANS[plan].price * seats, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags client price in reduce callbacks and quantity * body.price", () => {
    const res = scanAll({
      "app/api/bad-reduce/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const total = items.reduce((s: number, i: any) => s + i.price * i.quantity, 0);
          await stripe.paymentIntents.create({ amount: total, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/bad-destruct-reduce/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const total = items.reduce((s: number, { price, qty }: any) => s + price * qty, 0);
          await stripe.paymentIntents.create({ amount: total, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/bad-mul/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const body = await req.json();
          await stripe.paymentIntents.create({ amount: body.quantity * body.price, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/bad-form-mul/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const formData = await req.formData();
          await stripe.paymentIntents.create({
            amount: Number(formData.get("quantity")) * Number(formData.get("price")),
            currency: "usd",
          });
          return Response.json({ ok: true });
        }
      `,
      "app/api/bad-nested-reduce/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const total = items.reduce((s: number, i: any) => s + i.price_data.unit_amount, 0);
          await stripe.paymentIntents.create({ amount: total, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    const priceFindings = res.findings.filter((f) => f.ruleId === "billing/price-from-client");
    assert.equal(priceFindings.length, 5, JSON.stringify(res.findings, null, 2));
  });
});

describe("REVIEW-3 blocker 3: symbol scoping and subscription status sync", () => {
  it("passes read-only success page importing from a file with an unrelated write helper", () => {
    const res = scanAll({
      "lib/orders.ts": `
        export async function getOrder(sessionId: string) {
          return prisma.order.findFirst({ where: { stripeSessionId: sessionId } });
        }
        export async function createOrder(data: any) {
          return prisma.order.create({ data });
        }
      `,
      "app/success/page.tsx": `
        import { getOrder } from "@/lib/orders";
        export default async function SuccessPage({ searchParams }: { searchParams: Promise<{ session_id?: string }> }) {
          const { session_id } = await searchParams;
          if (!session_id) return null;
          const order = await getOrder(session_id);
          return <div>{order?.id}</div>;
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("passes saas-starter checkout route persisting retrieved subscription.status, but still flags log-only", () => {
    const res = scanAll({
      "app/api/stripe/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function GET(request: Request) {
          const url = new URL(request.url);
          const sessionId = url.searchParams.get("session_id");
          if (!sessionId) return Response.redirect("/pricing");
          const session = await stripe.checkout.sessions.retrieve(sessionId, { expand: ["customer", "subscription"] });
          const subscription = await stripe.subscriptions.retrieve(session.subscription as string);
          await db.update(teams).set({
            stripeSubscriptionId: subscription.id,
            subscriptionStatus: subscription.status,
          });
          return Response.redirect("/dashboard");
        }
      `,
      "app/api/stripe/checkout-guard/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function GET(request: Request) {
          const url = new URL(request.url);
          const sessionId = url.searchParams.get("session_id");
          if (!sessionId) return Response.redirect("/pricing");
          const session = await stripe.checkout.sessions.retrieve(sessionId);
          const subscription = await stripe.subscriptions.retrieve(session.subscription as string);
          if (subscription.status !== "active" && subscription.status !== "trialing") {
            return Response.redirect("/pricing");
          }
          await db.update(teams).set({ plan: "pro" });
          return Response.redirect("/dashboard");
        }
      `,
      "app/checkout/bad-log/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function GET(request: Request) {
          const url = new URL(request.url);
          const sessionId = url.searchParams.get("session_id");
          if (!sessionId) return Response.redirect("/pricing");
          const session = await stripe.checkout.sessions.retrieve(sessionId);
          const subscription = await stripe.subscriptions.retrieve(session.subscription as string);
          console.log(subscription.status);
          await db.update(teams).set({ plan: "pro" });
          return Response.redirect("/dashboard");
        }
      `,
    });
    const successFindings = res.findings.filter((f) => f.ruleId === "stripe/fulfill-from-success-url");
    assert.equal(successFindings.length, 1);
    assert.equal(successFindings[0]?.file, "app/checkout/bad-log/route.ts");
  });

  it("ignores unrelated billing helpers in the same file for webhook-duplicate-risk", () => {
    const res = scanAll({
      "lib/billing.ts": `
        export async function syncSubscription(userId: string) {
          return supabase.from("subscriptions").upsert({ user_id: userId, status: "active" });
        }
        export async function grantCredits(userId: string, amount: number) {
          return supabase.from("credit_ledger").insert({ user_id: userId, credits: amount });
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        import { syncSubscription } from "@/lib/billing";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const sig = req.headers.get("stripe-signature")!;
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return new Response("", { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, sig, secret);
          if (event.type === "customer.subscription.updated") {
            await syncSubscription("u_1");
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});

describe("REVIEW-3 blocker 4: open email relay and Svix new Webhook().verify()", () => {
  it("flags open email relays with wrapped array recipient and parseAsync input", () => {
    const res = scanAll({
      "app/api/relay1/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const { email, subject, html } = await req.json();
          const to = [email];
          await resend.emails.send({ from: "a@b.co", to, subject, html });
          return Response.json({ ok: true });
        }
      `,
      "app/api/relay2/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const data = await Schema.parseAsync(await req.json());
          await resend.emails.send({ from: "a@b.co", to: data.email, subject: data.subject, html: data.html });
          return Response.json({ ok: true });
        }
      `,
      "app/api/relay3/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const { key, subject, html } = await req.json();
          await resend.emails.send({ from: "a@b.co", to: process.env[key]!, subject, html });
          return Response.json({ ok: true });
        }
      `,
    });
    const noAuth = res.findings.filter((f) => f.ruleId === "api/paid-route-no-auth");
    assert.equal(noAuth.length, 3, JSON.stringify(res.findings, null, 2));
  });

  it("still exempts fixed-recipient contact forms and accepts Svix Webhook().verify()", () => {
    const res = scanAll({
      "app/api/contact/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        const SUPPORT_EMAIL = "support@example.com";
        export async function POST(req: Request) {
          const { subject, html } = await req.json();
          await resend.emails.send({ from: "a@b.co", to: SUPPORT_EMAIL, subject, html });
          await resend.emails.send({ from: "a@b.co", to: ["team@example.com"], subject, html });
          await resend.emails.send({ from: "a@b.co", to: process.env.CONTACT_EMAIL!, subject, html });
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/clerk/route.ts": `
        import { Webhook } from "svix";
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.text();
          const evt: any = new Webhook(process.env.CLERK_WEBHOOK_SECRET!).verify(body, {});
          await resend.emails.send({ from: "a@b.co", to: evt.data.email, subject: "Welcome", html: "<p>Hi</p>" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/clerk-var/route.ts": `
        import { Webhook } from "svix";
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.text();
          const wh = new Webhook(process.env.CLERK_WEBHOOK_SECRET!);
          const evt: any = wh.verify(body, {});
          await resend.emails.send({ from: "a@b.co", to: evt.data.email, subject: "Welcome", html: "<p>Hi</p>" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});

describe("REVIEW-3 blocker 5: exact filter value check in client-supplied-id", () => {
  it("flags canceling client-supplied id when query only filters by user_id", () => {
    const res = scanAll({
      "app/api/cancel/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const { data: profile } = await supabase.from("profiles").select("*").eq("user_id", user.id).single();
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true, profile });
        }
      `,
    });
    const idFindings = res.findings.filter((f) => f.ruleId === "billing/client-supplied-id");
    assert.equal(idFindings.length, 1, JSON.stringify(res.findings, null, 2));
  });

  it("passes when query actually filters by both the client id value and server user_id", () => {
    const res = scanAll({
      "app/api/cancel-supa/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const { data: sub } = await supabase.from("subscriptions").select("*").eq("stripe_id", id).eq("user_id", user.id).single();
          if (!sub) return new Response("", { status: 404 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/cancel-prisma/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const body = await req.json();
          const sub = await prisma.subscription.findFirst({ where: { id: body.id, userId: user.id } });
          if (!sub) return new Response("", { status: 404 });
          await stripe.subscriptions.cancel(body.id);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});
