import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

function scanAll(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-review4-"));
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

const VERIFIED_WEBHOOK_PREFIX = `
import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
function verifyEvent(raw: string, sig: string) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret) throw new Error("missing secret");
  return stripe.webhooks.constructEvent(raw, sig, secret);
}
`;

describe("REVIEW-4 blocker 1: private functions in helper files", () => {
  it("passes clean helpers with private dedup, private payment_status check, private success retrieve, unrelated createOrder, and mutual recursion", () => {
    const res = scanAll({
      // 1. Webhook helper that dedups through a private alreadyProcessed(event.id)
      "lib/webhook-dedup.ts": `
        async function alreadyProcessed(id: string) {
          return prisma.webhookEvent.findUnique({ where: { id } });
        }
        export async function handleStripeEvent(event: any) {
          if (await alreadyProcessed(event.id)) return;
          await prisma.user.update({ where: { id: event.data.object.metadata.userId }, data: { credits: { increment: 100 } } });
        }
      `,
      "app/api/webhooks/stripe-dedup/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        import { handleStripeEvent } from "@/lib/webhook-dedup";
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          await handleStripeEvent(event);
          return Response.json({ ok: true });
        }
      `,

      // 2. payment_status checked in a private function the helper calls
      "lib/webhook-paid.ts": `
        async function fulfillIfPaid(session: any) {
          if (session.payment_status !== "paid") return;
          await supabase.from("subscriptions").upsert({ user_id: session.metadata.userId, plan: "pro" });
        }
        export async function processCheckout(event: any) {
          if (event.type === "checkout.session.completed") {
            await fulfillIfPaid(event.data.object);
          }
        }
      `,
      "app/api/webhooks/stripe-paid/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        import { processCheckout } from "@/lib/webhook-paid";
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          await processCheckout(event);
          return Response.json({ ok: true });
        }
      `,

      // 3. Success page whose helper retrieves the session and checks payment_status in a private function
      "lib/success-sync.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        async function fetchVerifiedSession(sessionId: string) {
          const session = await stripe.checkout.sessions.retrieve(sessionId);
          if (session.payment_status !== "paid") return null;
          return session;
        }
        async function persistPlan(userId: string) {
          await supabase.from("profiles").update({ plan: "pro" }).eq("id", userId);
        }
        export async function completeCheckout(sessionId: string) {
          const session = await fetchVerifiedSession(sessionId);
          if (!session) return;
          await persistPlan(session.metadata?.userId ?? "");
        }
      `,
      "app/checkout/success/page.tsx": `
        import { completeCheckout } from "@/lib/success-sync";
        export default async function SuccessPage({ searchParams }: { searchParams: Promise<{ session_id?: string }> }) {
          const { session_id } = await searchParams;
          if (session_id) await completeCheckout(session_id);
          return <div>Done</div>;
        }
      `,

      // 4. Read-only success page calling getOrder() from a file that also has an unrelated createOrder()
      "lib/orders.ts": `
        export async function getOrder(sessionId: string) {
          return prisma.order.findFirst({ where: { stripeSessionId: sessionId } });
        }
        export async function createOrder(data: any) {
          return prisma.order.create({ data });
        }
      `,
      "app/thank-you/page.tsx": `
        import { getOrder } from "@/lib/orders";
        export default async function ThankYouPage({ searchParams }: { searchParams: Promise<{ session_id?: string }> }) {
          const { session_id } = await searchParams;
          const order = session_id ? await getOrder(session_id) : null;
          return <div>{order?.id}</div>;
        }
      `,

      // 5. Two helpers that call each other (must not loop forever)
      "lib/mutual.ts": `
        async function ping(n: number) {
          if (n <= 0) return;
          return pong(n - 1);
        }
        async function pong(n: number) {
          if (n <= 0) return;
          return ping(n - 1);
        }
        export async function runMutual(n: number) {
          await ping(n);
        }
      `,
      "app/api/webhooks/stripe-mutual/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        import { runMutual } from "@/lib/mutual";
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          if (event.type === "customer.created") await runMutual(1);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("flags credit increment in a private function, static class method, and aliased export as stripe/webhook-duplicate-risk", () => {
    const privateRes = scanAll({
      "lib/priv-credit.ts": `
        async function bumpCredits(userId: string) {
          await prisma.user.update({ where: { id: userId }, data: { credits: { increment: 50 } } });
        }
        export async function handleEvent(event: any) {
          await bumpCredits(event.data.object.metadata.userId);
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        import { handleEvent } from "@/lib/priv-credit";
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          await handleEvent(event);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      privateRes.findings.map((f) => f.ruleId),
      ["stripe/webhook-duplicate-risk"],
    );

    const staticClassRes = scanAll({
      "lib/class-credit.ts": `
        export class BillingHandler {
          static async handleEvent(event: any) {
            await prisma.user.update({ where: { id: event.data.object.metadata.userId }, data: { credits: { increment: 50 } } });
          }
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        import { BillingHandler } from "@/lib/class-credit";
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          await BillingHandler.handleEvent(event);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      staticClassRes.findings.map((f) => f.ruleId),
      ["stripe/webhook-duplicate-risk"],
    );

    const aliasedExportRes = scanAll({
      "lib/alias-credit.ts": `
        async function impl(event: any) {
          await prisma.user.update({ where: { id: event.data.object.metadata.userId }, data: { credits: { increment: 50 } } });
        }
        export { impl as handleAliasedEvent };
      `,
      "app/api/webhooks/stripe/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        import { handleAliasedEvent } from "@/lib/alias-credit";
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          await handleAliasedEvent(event);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      aliasedExportRes.findings.map((f) => f.ruleId),
      ["stripe/webhook-duplicate-risk"],
    );
  });

  it("flags plan update in a private handleCheckout() in helper and in route file as stripe/fulfill-unpaid-order", () => {
    const helperRes = scanAll({
      "lib/checkout-handler.ts": `
        async function handleCheckout(session: any) {
          await supabase.from("subscriptions").upsert({ user_id: session.metadata.userId, plan: "pro" });
        }
        export async function dispatchEvent(event: any) {
          if (event.type === "checkout.session.completed") {
            await handleCheckout(event.data.object);
          }
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        import { dispatchEvent } from "@/lib/checkout-handler";
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          await dispatchEvent(event);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      helperRes.findings.map((f) => f.ruleId),
      ["stripe/fulfill-unpaid-order"],
    );

    const sameFileRes = scanAll({
      "app/api/webhooks/stripe/route.ts": `
        ${VERIFIED_WEBHOOK_PREFIX}
        async function handleCheckout(session: any) {
          await supabase.from("subscriptions").upsert({ user_id: session.metadata.userId, plan: "pro" });
        }
        export async function POST(req: Request) {
          const event = verifyEvent(await req.text(), req.headers.get("stripe-signature")!);
          if (event.type === "checkout.session.completed") {
            await handleCheckout(event.data.object);
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      sameFileRes.findings.map((f) => f.ruleId),
      ["stripe/fulfill-unpaid-order"],
    );
  });

  it("flags success page whose helper writes the plan in a private function as stripe/fulfill-from-success-url", () => {
    const res = scanAll({
      "lib/success-write.ts": `
        async function writePlan(userId: string) {
          await supabase.from("profiles").update({ plan: "pro" }).eq("id", userId);
        }
        export async function handleSuccess(userId: string) {
          await writePlan(userId);
        }
      `,
      "app/success/page.tsx": `
        import { handleSuccess } from "@/lib/success-write";
        export default async function SuccessPage({ searchParams }: { searchParams: Promise<{ session_id?: string; userId?: string }> }) {
          const { session_id, userId } = await searchParams;
          if (session_id && userId) await handleSuccess(userId);
          return <div>Thanks</div>;
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/fulfill-from-success-url"],
    );
  });
});

describe("REVIEW-4 blocker 2: contact forms vs client-controlled recipients", () => {
  it("passes local const env/literal recipients and imported siteConfig.email", () => {
    const res = scanAll({
      "lib/config.ts": `
        export const siteConfig = { email: "support@example.com" };
      `,
      "app/api/contact-env/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.json();
          const to = process.env.CONTACT_EMAIL!;
          await resend.emails.send({ from: "a@b.co", to, subject: "Contact", text: body.message });
          return Response.json({ ok: true });
        }
      `,
      "app/api/contact-literal/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.json();
          const to = "me@example.com";
          await resend.emails.send({ from: "a@b.co", to, subject: "Contact", text: body.message });
          return Response.json({ ok: true });
        }
      `,
      "app/api/contact-config/route.ts": `
        import { Resend } from "resend";
        import { siteConfig } from "@/lib/config";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.json();
          await resend.emails.send({ from: "a@b.co", to: siteConfig.email, subject: "Contact", text: body.message });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("flags local body.email, nested body.to.email, reassigned let to, and looped r.email as api/paid-route-no-auth", () => {
    const cases: Record<string, string> = {
      "app/api/r1/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.json();
          const to = body.email;
          await resend.emails.send({ from: "a@b.co", to, subject: "Hi", text: "Hello" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/r2/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.json();
          await resend.emails.send({ from: "a@b.co", to: body.to.email, subject: "Hi", text: "Hello" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/r3/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.json();
          let to = "a@b.co";
          if (body.to) to = body.to;
          await resend.emails.send({ from: "a@b.co", to, subject: "Hi", text: "Hello" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/r4/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const body = await req.json();
          for (const r of body.list) {
            await resend.emails.send({ from: "a@b.co", to: r.email, subject: "Hi", text: "Hello" });
          }
          return Response.json({ ok: true });
        }
      `,
    };

    for (const [file, code] of Object.entries(cases)) {
      const res = scanAll({ [file]: code });
      assert.ok(
        res.findings.some((f) => f.ruleId === "api/paid-route-no-auth"),
        `Expected api/paid-route-no-auth for ${file}, got ${JSON.stringify(res.findings)}`,
      );
    }
  });
});

describe("REVIEW-4 blocker 3: ownership checks before stripe.subscriptions.cancel(id)", () => {
  it("passes findUnique + owner check and Drizzle where(and(eq(...), eq(...)))", () => {
    const res = scanAll({
      "app/api/cancel-prisma/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const sub = await prisma.subscription.findUnique({ where: { stripeId: id } });
          if (!sub || sub.userId !== user.id) return new Response("", { status: 403 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/cancel-drizzle/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const rows = await db
            .select()
            .from(subs)
            .where(and(eq(subs.stripeId, id), eq(subs.userId, user.id)));
          if (rows.length === 0) return new Response("", { status: 403 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("flags uncompared row owner, owner compared to body.userId, and unrelated row owner as billing/client-supplied-id", () => {
    const cases: Record<string, string> = {
      "app/api/cancel-no-cmp/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const sub = await prisma.subscription.findUnique({ where: { stripeId: id } });
          if (!sub) return new Response("", { status: 404 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/cancel-body-user/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id, userId } = await req.json();
          const sub = await prisma.subscription.findUnique({ where: { stripeId: id } });
          if (!sub || sub.userId !== userId) return new Response("", { status: 403 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/cancel-unrelated-row/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { id } = await req.json();
          const other = await prisma.profile.findUnique({ where: { email: user.email } });
          if (!other || other.userId !== user.id) return new Response("", { status: 403 });
          await stripe.subscriptions.cancel(id);
          return Response.json({ ok: true });
        }
      `,
    };

    for (const [file, code] of Object.entries(cases)) {
      const res = scanAll({ [file]: code });
      assert.deepEqual(
        res.findings.map((f) => f.ruleId),
        ["billing/client-supplied-id"],
        `Expected billing/client-supplied-id for ${file}`,
      );
    }
  });
});

describe("REVIEW-4 small regression: cart reduce totals", () => {
  it("flags priceInCents, unitPrice, price_cents, amountCents, and total in reduce as billing/price-from-client", () => {
    const fields = ["priceInCents", "unitPrice", "price_cents", "amountCents", "total"];
    for (const field of fields) {
      const res = scanAll({
        "app/api/cart/route.ts": `
          import Stripe from "stripe";
          const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
          export async function POST(req: Request) {
            const { items } = await req.json();
            const total = items.reduce((s: number, i: any) => s + i.${field} * i.quantity, 0);
            await stripe.paymentIntents.create({ amount: total, currency: "usd" });
            return Response.json({ ok: true });
          }
        `,
      });
      assert.deepEqual(
        res.findings.map((f) => f.ruleId),
        ["billing/price-from-client"],
        `Expected billing/price-from-client for i.${field}`,
      );
    }
  });

  it("allows PRICES[i.id].price * i.quantity in reduce", () => {
    const res = scanAll({
      "app/api/cart-safe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PRICES: Record<string, { price: number }> = { pro: { price: 1500 } };
        export async function POST(req: Request) {
          const { items } = await req.json();
          const total = items.reduce((s: number, i: any) => s + PRICES[i.id].price * i.quantity, 0);
          await stripe.paymentIntents.create({ amount: total, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});
