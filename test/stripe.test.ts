import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { STRIPE_RULES } from "../src/rules/stripe/index.js";

function scanVirtualRepo(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-stripe-"));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(dir, relPath);
      mkdirSync(dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, content, "utf8");
    }
    return scanProject(dir, STRIPE_RULES);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("Rule 1: stripe/webhook-not-verified", () => {
  it("flags an unverified Stripe webhook route", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        export async function POST(req: Request) {
          const event = await req.json();
          if (event.type === "invoice.paid") {
            return Response.json({ ok: true });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/webhook-not-verified"],
    );
  });

  it("does not flag helper files outside route entrypoints", () => {
    const res = scanVirtualRepo({
      "lib/stripe-handlers.ts": `
        export async function handleStripeEvent(event: any) {
          switch (event.type) {
            case "invoice.paid":
              return;
          }
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("allows verification in a one-hop imported helper", () => {
    const res = scanVirtualRepo({
      "lib/verify-stripe.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export function verifyStripe(raw: string, sig: string) {
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) throw new Error("missing");
          return stripe.webhooks.constructEvent(raw, sig, secret);
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        import { verifyStripe } from "@/lib/verify-stripe";
        export async function POST(req: Request) {
          const raw = await req.text();
          const event = verifyStripe(raw, req.headers.get("stripe-signature")!);
          if (event.type === "invoice.paid") {
            return Response.json({ ok: true });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 2: stripe/webhook-body-parsed", () => {
  it("flags passing req.json() or JSON.stringify() into constructEvent", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const body = await req.json();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(JSON.stringify(body), req.headers.get("stripe-signature")!, secret);
          return Response.json({ id: event.id });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/webhook-body-parsed"],
    );
  });

  it("passes clean raw req.text() with constructEventAsync", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const sig = req.headers.get("stripe-signature");
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!sig || !secret) return Response.json({ error: "bad" }, { status: 400 });
          const event = await stripe.webhooks.constructEventAsync(raw, sig, secret);
          return Response.json({ id: event.id });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 3: stripe/webhook-secret-optional", () => {
  it("flags unguarded empty fallback passed to constructEvent", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const sig = req.headers.get("stripe-signature")!;
          const secret = process.env.STRIPE_WEBHOOK_SECRET ?? "";
          const event = stripe.webhooks.constructEvent(raw, sig, secret);
          return Response.json({ id: event.id });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/webhook-secret-optional"],
    );
  });

  it("honors a fail-closed guard after ?? empty fallback", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const sig = req.headers.get("stripe-signature")!;
          const secret = process.env.STRIPE_WEBHOOK_SECRET ?? "";
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, sig, secret);
          return Response.json({ id: event.id });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("flags soft if (secret) skipping verification", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const sig = req.headers.get("stripe-signature")!;
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          let event;
          if (secret) {
            event = stripe.webhooks.constructEvent(raw, sig, secret);
          } else {
            event = JSON.parse(raw);
          }
          return Response.json({ id: event.id });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/webhook-secret-optional"],
    );
  });
});

describe("Rule 4: stripe/webhook-duplicate-risk", () => {
  it("flags credit increment RPC without event.id or session deduplication", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            if (session.payment_status === "paid") {
              await supabase.rpc("add_credits", { user_id: session.metadata.userId, amount: 100 });
            }
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/webhook-duplicate-risk"],
    );
  });

  it("allows idempotent upserts without flagging", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "customer.subscription.updated") {
            const sub = event.data.object as any;
            await supabase.from("subscriptions").upsert({ stripe_sub_id: sub.id, status: sub.status });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("does not flag stripe.checkout.sessions.create in a shared payments helper", () => {
    const res = scanVirtualRepo({
      "lib/payments/stripe.ts": `
        import Stripe from "stripe";
        export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function createCheckout(priceId: string) {
          return stripe.checkout.sessions.create({
            mode: "subscription",
            line_items: [{ price: priceId, quantity: 1 }],
            success_url: "https://app.test/success",
          });
        }
        export async function handleSubscriptionChange() {
          return;
        }
      `,
      "app/api/stripe/webhook/route.ts": `
        import { handleSubscriptionChange, stripe } from "@/lib/payments/stripe";
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "customer.subscription.updated") {
            await handleSubscriptionChange();
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("allows deduplication via Checkout Session ID", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            if (session.payment_status !== "paid") return Response.json({ ok: true });
            const existing = await supabase.from("orders").select("id").eq("checkout_session_id", session.id).maybeSingle();
            if (existing.data) return Response.json({ ok: true });
            await supabase.rpc("add_credits", { user_id: session.metadata.userId, amount: 100 });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 5: stripe/fulfill-unpaid-order", () => {
  it("flags fulfilling on checkout.session.completed without checking payment_status", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            await supabase.from("processed_events").insert({ event_id: event.id });
            await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata.userId);
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/fulfill-unpaid-order"],
    );
  });

  it("exempts subscription-mode sync that retrieves Stripe subscription status", () => {
    const res = scanVirtualRepo({
      "lib/sync-sub.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function upsertUserSubscription(subscriptionId: string) {
          const subscription = await stripe.subscriptions.retrieve(subscriptionId);
          await supabase.from("subscriptions").upsert({ id: subscription.id, status: subscription.status });
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        import { upsertUserSubscription } from "@/lib/sync-sub";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            if (session.mode === "subscription") {
              await upsertUserSubscription(session.subscription);
            }
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("passes when payment_status is checked inside a same-file fulfill helper", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        async function fulfillCheckout(session: any) {
          if (session.payment_status !== "paid") return;
          await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata.userId);
        }
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            await fulfillCheckout(event.data.object);
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 6: stripe/fulfill-from-success-url", () => {
  it("flags granting a plan on a success page from URL params without Stripe retrieve", () => {
    const res = scanVirtualRepo({
      "app/checkout/success/page.tsx": `
        export default async function SuccessPage({ searchParams }: { searchParams: { paid?: string; userId?: string } }) {
          if (searchParams.paid === "true") {
            await supabase.from("profiles").update({ plan: "pro" }).eq("id", searchParams.userId);
          }
          return <div>Thanks!</div>;
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["stripe/fulfill-from-success-url"],
    );
  });

  it("does not flag non-Stripe webhook callbacks with token query params", () => {
    const res = scanVirtualRepo({
      "app/api/webhook/muapi/route.ts": `
        export async function POST(req: Request) {
          const token = new URL(req.url).searchParams.get("token");
          if (!verifyWebhookToken(token)) return Response.json({ error: "unauth" }, { status: 401 });
          await prisma.creditLedger.create({ data: { amount: 10 } });
          return Response.json({ success: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("passes a read-only success page with no billing write", () => {
    const res = scanVirtualRepo({
      "app/checkout/success/page.tsx": `
        export default async function SuccessPage({ searchParams }: { searchParams: { session_id?: string } }) {
          return <div>Payment received ({searchParams.session_id})</div>;
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("passes a success page that retrieves the session from Stripe first", () => {
    const res = scanVirtualRepo({
      "app/checkout/success/page.tsx": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export default async function SuccessPage({ searchParams }: { searchParams: { session_id?: string } }) {
          if (searchParams.session_id) {
            const session = await stripe.checkout.sessions.retrieve(searchParams.session_id);
            if (session.payment_status === "paid") {
              await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata?.userId);
            }
          }
          return <div>Thanks!</div>;
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});
