import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

function scanAll(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-review5-"));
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

const VERIFIED_WEBHOOK = `
import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
function verifyEvent(raw: string, sig: string) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret) throw new Error("missing secret");
  return stripe.webhooks.constructEvent(raw, sig, secret);
}
`;

describe("REVIEW-5 blocker 1: payment_status guards (break, combined if, const boolean)", () => {
  it("passes break in case, combined if condition, and const boolean variable derived from payment_status", () => {
    const res = scanAll({
      "app/api/webhooks/stripe-break/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          const session = event.data.object as any;
          switch (event.type) {
            case "checkout.session.completed": {
              if (session.payment_status !== "paid") break;
              await prisma.user.update({ where: { id: session.metadata.userId }, data: { plan: "pro" } });
              break;
            }
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe-combined/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          const session = event.data.object as any;
          if (event.type === "checkout.session.completed" && session.payment_status === "paid") {
            await prisma.user.update({ where: { id: session.metadata.userId }, data: { plan: "pro" } });
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe-bool/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          const session = event.data.object as any;
          if (event.type === "checkout.session.completed") {
            const isPaid = session.payment_status === "paid";
            if (!isPaid) return new Response("ok");
            await prisma.user.update({ where: { id: session.metadata.userId }, data: { plan: "pro" } });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags unguarded const isPaid and break inside a nested loop as stripe/fulfill-unpaid-order", () => {
    const res1 = scanAll({
      "app/api/webhooks/stripe/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          const session = event.data.object as any;
          if (event.type === "checkout.session.completed") {
            const isPaid = session.payment_status === "paid";
            console.log(isPaid);
            await prisma.user.update({ where: { id: session.metadata.userId }, data: { plan: "pro" } });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res1.findings.map((f) => f.ruleId),
      ["stripe/fulfill-unpaid-order"],
    );

    const res2 = scanAll({
      "app/api/webhooks/stripe/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          const session = event.data.object as any;
          switch (event.type) {
            case "checkout.session.completed": {
              for (const x of [1]) {
                if (session.payment_status !== "paid") break;
              }
              await prisma.user.update({ where: { id: session.metadata.userId }, data: { plan: "pro" } });
              break;
            }
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res2.findings.map((f) => f.ruleId),
      ["stripe/fulfill-unpaid-order"],
    );
  });
});

describe("REVIEW-5 blocker 2: Next.js redirect() and notFound() count as exits", () => {
  it("accepts redirect() on success page and notFound() on ownership guard", () => {
    const res = scanAll({
      "app/checkout/success/page.tsx": `
        import { redirect } from "next/navigation";
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export default async function Page({ searchParams }: { searchParams: Promise<{ session_id?: string }> }) {
          const { session_id } = await searchParams;
          if (!session_id) redirect("/pricing");
          const session = await stripe.checkout.sessions.retrieve(session_id);
          if (session.payment_status !== "paid") redirect("/pricing");
          await prisma.user.update({ where: { id: session.metadata?.userId }, data: { plan: "pro" } });
          return <div>Done</div>;
        }
      `,
      "app/api/cancel/route.ts": `
        import { notFound } from "next/navigation";
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const sub = await prisma.subscription.findUnique({ where: { stripeId: id } });
          if (sub?.userId !== user.id) notFound();
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});

describe("REVIEW-5 blocker 3: reduce priceId server lookups", () => {
  it("allows PRICES[i.priceId], PRICES.get(i.priceId), and PRICES[i.price_id] in reduce", () => {
    const res = scanAll({
      "app/api/cart1/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PRICES: Record<string, number> = { p1: 1000 };
        export async function POST(req: Request) {
          const { items } = await req.json();
          const amount = items.reduce((s: number, i: any) => s + PRICES[i.priceId] * i.quantity, 0);
          await stripe.paymentIntents.create({ amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/cart2/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PRICES = new Map<string, number>([["p1", 1000]]);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const amount = items.reduce((s: number, i: any) => s + (PRICES.get(i.priceId) ?? 0) * i.quantity, 0);
          await stripe.paymentIntents.create({ amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/cart3/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PRICES: Record<string, number> = { p1: 1000 };
        export async function POST(req: Request) {
          const { items } = await req.json();
          const amount = items.reduce((s: number, i: any) => s + PRICES[i.price_id] * i.quantity, 0);
          await stripe.paymentIntents.create({ amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags i.unitPrice in reduce as billing/price-from-client", () => {
    const res = scanAll({
      "app/api/cart-bad/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const amount = items.reduce((s: number, i: any) => s + i.unitPrice * i.quantity, 0);
          await stripe.paymentIntents.create({ amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/price-from-client"],
    );
  });
});

describe("REVIEW-5 blocker 4: admin guards and Stripe/Prisma ownership checks", () => {
  it("passes isAdmin/is_admin guards, Stripe sub.customer/metadata.userId checks, findFirstOrThrow, positive if, and admin price routes", () => {
    const res = scanAll({
      "app/api/admin-id/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user?.isAdmin) return new Response("", { status: 403 });
          const { id } = await req.json();
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/admin-snake/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const profile = await getProfile();
          if (!profile.is_admin) return new Response("", { status: 403 });
          const { customerId } = await req.json();
          await stripe.billingPortal.sessions.create({ customer: customerId, return_url: "https://app.test" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/stripe-sub-customer/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const sub = await stripe.subscriptions.retrieve(id);
          if (sub.customer !== user.stripeCustomerId) return new Response("", { status: 403 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/stripe-sub-meta/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const sub = await stripe.subscriptions.retrieve(id);
          if (sub.metadata.userId !== user.id) return new Response("", { status: 403 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/prisma-throw/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          await prisma.subscription.findFirstOrThrow({ where: { stripeId: id, userId: user.id } });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/positive-owner/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const sub = await prisma.subscription.findUnique({ where: { stripeId: id } });
          if (sub?.userId === user.id) {
            await stripe.subscriptions.cancel(id);
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/admin-coupon/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          await requireAdmin();
          const { percent_off } = await req.json();
          await stripe.coupons.create({ percent_off, duration: "once" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/admin-credits/route.ts": `
        export async function POST(req: Request) {
          const user = await getUser();
          if (!user.isAdmin) return new Response("", { status: 403 });
          const { userId, credits } = await req.json();
          await supabase.from("credits").update({ credits }).eq("user_id", userId);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags client-supplied isAdmin, non-exiting isAdmin check, and unverified retrieve+cancel", () => {
    const res1 = scanAll({
      "app/api/fake-admin/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { isAdmin, amount } = await req.json();
          if (!isAdmin) return new Response("", { status: 403 });
          await stripe.paymentIntents.create({ amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res1.findings.map((f) => f.ruleId),
      ["billing/price-from-client"],
    );

    const res2 = scanAll({
      "app/api/log-admin/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const user = await getUser();
          if (!user.isAdmin) console.log("not admin");
          const { id } = await req.json();
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res2.findings.map((f) => f.ruleId),
      ["billing/client-supplied-id"],
    );

    const res3 = scanAll({
      "app/api/unverified-retrieve/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { id } = await req.json();
          const sub = await stripe.subscriptions.retrieve(id);
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true, sub });
        }
      `,
    });
    assert.ok(res3.findings.some((f) => f.ruleId === "billing/client-supplied-id"));
  });
});

describe("REVIEW-5 blocker 5: auth and webhook helpers followed into their own file", () => {
  it("passes auth helper calling same-file getServerAuthSession and webhook helper calling private verifyRaw", () => {
    const res = scanAll({
      "lib/auth.ts": `
        export const getServerAuthSession = () => getServerSession(authOptions);
        export async function getCurrentUser() {
          const session = await getServerAuthSession();
          return session?.user;
        }
      `,
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getCurrentUser } from "@/lib/auth";
        export async function POST(req: Request) {
          const user = await getCurrentUser();
          if (!user) return new Response("", { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "lib/stripe-verify.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        function verifyRaw(body: string, sig: string) {
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) throw new Error("missing");
          return stripe.webhooks.constructEvent(body, sig, secret);
        }
        export function parseStripeWebhook(body: string, sig: string) {
          return verifyRaw(body, sig);
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        import { parseStripeWebhook } from "@/lib/stripe-verify";
        export async function POST(req: Request) {
          const event = parseStripeWebhook(await req.text(), req.headers.get("stripe-signature")!);
          return Response.json({ id: event.id });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags when route ignores getCurrentUser() return value as api/paid-route-no-auth", () => {
    const res = scanAll({
      "lib/auth.ts": `
        export const getServerAuthSession = () => getServerSession(authOptions);
        export async function getCurrentUser() {
          const session = await getServerAuthSession();
          return session?.user;
        }
      `,
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { getCurrentUser } from "@/lib/auth";
        export async function POST(req: Request) {
          await getCurrentUser();
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["api/paid-route-no-auth"],
    );
  });
});

describe("REVIEW-5 non-blocking fixes: webhook rpc/redis dedup and circular contact constants", () => {
  it("accepts rpc with event.id, redis.exists(event.id), and redis.setnx(event.id)", () => {
    const res = scanAll({
      "app/api/webhooks/stripe-rpc/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          await supabase.rpc("grant_credits", { p_event_id: event.id, p_amount: 100 });
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe-redis1/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          if (await redis.exists(event.id)) return Response.json({ ok: true });
          await prisma.user.update({ where: { id: "u1" }, data: { credits: { increment: 100 } } });
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe-redis2/route.ts": `
        ${VERIFIED_WEBHOOK}
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          const claimed = await redis.setnx(event.id, "1");
          if (!claimed) return Response.json({ ok: true });
          await prisma.user.update({ where: { id: "u1" }, data: { credits: { increment: 100 } } });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("does not stack-overflow on circular local const recipients and flags api/paid-route-no-auth", () => {
    const res = scanAll({
      "app/api/circular/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const a = b;
          const b = a;
          await resend.emails.send({ from: "a@b.co", to: a, subject: "Hi", text: "Hello" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.coverage.skippedFiles.length, 0);
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["api/paid-route-no-auth"],
    );
  });
});
