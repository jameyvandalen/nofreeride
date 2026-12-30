import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";
import { STRIPE_RULES } from "../src/rules/stripe/index.js";

function scanAllRules(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-stripe-all-"));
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

  it("flags api/stripe-hook and neutral paths branching on Stripe events without importing stripe", () => {
    const res = scanVirtualRepo({
      "app/api/stripe-hook/route.ts": `
        export async function POST(req: Request) {
          const event = await req.json();
          if (event.type === "checkout.session.completed") {
            await db.update(users).set({ plan: "pro" });
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/billing/events/route.ts": `
        export async function POST(req: Request) {
          const event = await req.json();
          switch (event.type) {
            case "invoice.paid":
              return Response.json({ ok: true });
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/billing/dispatch/route.ts": `
        const HANDLERS: Record<string, (e: any) => Promise<void>> = {
          "customer.subscription.deleted": async () => {},
        };
        export async function POST(req: Request) {
          const event = await req.json();
          await HANDLERS[event.type]?.(event);
          return Response.json({ ok: true });
        }
      `,
      "app/api/stripe/hooks/route.ts": `
        export async function POST(req: Request) {
          const event = await req.json();
          await handleRawEvent(event);
          return Response.json({ ok: true });
        }
      `,
    });
    const unverifiedFiles = res.findings
      .filter((f) => f.ruleId === "stripe/webhook-not-verified")
      .map((f) => f.file)
      .sort();
    assert.deepEqual(unverifiedFiles, [
      "app/api/billing/dispatch/route.ts",
      "app/api/billing/events/route.ts",
      "app/api/stripe-hook/route.ts",
      "app/api/stripe/hooks/route.ts",
    ]);
    assert.ok(
      res.findings.some(
        (f) => f.file === "app/api/stripe-hook/route.ts" && f.ruleId === "stripe/fulfill-unpaid-order",
      ),
    );
  });

  it("still flags Stripe-importing webhooks using constants, Map, some, or indexOf", () => {
    const res = scanVirtualRepo({
      "app/api/billing/const-event/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const DONE = "checkout.session.completed";
        export async function POST(req: Request) {
          const event = await req.json();
          if (event.type === DONE) return Response.json({ ok: true, id: stripe.VERSION });
          return Response.json({ ok: true });
        }
      `,
      "app/api/billing/map-event/route.ts": `
        import Stripe from "stripe";
        const handlers = new Map([["checkout.session.completed", async () => {}]]);
        export async function POST(req: Request) {
          const event = await req.json();
          await handlers.get(event.type)?.();
          return Response.json({ ok: true });
        }
      `,
      "app/api/billing/some-event/route.ts": `
        import Stripe from "stripe";
        const EVENTS = ["invoice.paid", "checkout.session.completed"];
        export async function POST(req: Request) {
          const event = await req.json();
          if (EVENTS.some((t) => t === event.type)) return Response.json({ ok: true });
          return Response.json({ ok: true });
        }
      `,
      "app/api/billing/indexof-event/route.ts": `
        import Stripe from "stripe";
        const EVENTS = ["invoice.paid"];
        export async function POST(req: Request) {
          const event = await req.json();
          if (EVENTS.indexOf(event.type) !== -1) return Response.json({ ok: true });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.filter((f) => f.ruleId === "stripe/webhook-not-verified").map((f) => f.file).sort(),
      [
        "app/api/billing/const-event/route.ts",
        "app/api/billing/indexof-event/route.ts",
        "app/api/billing/map-event/route.ts",
        "app/api/billing/some-event/route.ts",
      ],
    );
  });

  it("does not flag non-Stripe webhooks, label maps, or webhook setup routes, and keeps billing rules active", () => {
    const res = scanAllRules({
      "app/api/webhooks/clerk/route.ts": `
        export async function POST(req: Request) {
          const event = await req.json();
          if (event.type === "user.created") return Response.json({ ok: true });
          return Response.json({ ok: true });
        }
      `,
      "app/api/github-hook/route.ts": `
        export async function POST(req: Request) {
          const payload = await req.json();
          if (payload.action === "opened") return Response.json({ ok: true });
          return Response.json({ ok: true });
        }
      `,
      "app/api/svix-hook/route.ts": `
        export async function POST(req: Request) {
          const payload = await req.json();
          return Response.json({ type: payload.type });
        }
      `,
      "app/api/supported-events/route.ts": `
        // Documentation endpoint listing checkout.session.completed
        export async function GET() {
          return Response.json({ events: ["checkout.session.completed", "invoice.paid"] });
        }
      `,
      "app/api/status-labels/route.ts": `
        const LABELS: Record<string, string> = { "invoice.paid": "Paid", "invoice.payment_failed": "Failed" };
        export async function POST(req: Request) {
          const { status } = await req.json();
          return Response.json({ label: LABELS[status] ?? "Unknown" });
        }
      `,
      "app/api/admin/setup-endpoint/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const LABELS = { "invoice.paid": "Paid" };
        export async function POST(req: Request) {
          const { url } = await req.json();
          await stripe.webhookEndpoints.create({
            url,
            enabled_events: ["checkout.session.completed", "invoice.paid"],
          });
          return Response.json({ ok: true, labels: LABELS });
        }
      `,
      "app/api/checkout-with-labels/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const LABELS = { "checkout.session.completed": "Complete" };
        export async function POST(req: Request) {
          const body = await req.json();
          const session = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: body.amount, product_data: { name: "Test" } }, quantity: 1 }],
            success_url: "https://app.test/success",
          });
          return Response.json({ url: session.url, labels: LABELS });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })),
      [{ file: "app/api/checkout-with-labels/route.ts", ruleId: "billing/price-from-client" }],
    );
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

  it("flags Drizzle sql credit increments without deduplication and passes deduplicated ones", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe-bad/route.ts": `
        import Stripe from "stripe";
        import { eq, sql } from "drizzle-orm";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            if (session.payment_status === "paid") {
              await db
                .update(users)
                .set({ credits: sql\`\${users.credits} + 100\` })
                .where(eq(users.id, session.metadata.userId));
            }
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe-safe/route.ts": `
        import Stripe from "stripe";
        import { eq, sql } from "drizzle-orm";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            if (session.payment_status === "paid") {
              await db.insert(stripeEvents).values({ id: event.id }).onConflictDoNothing();
              await db
                .update(users)
                .set({ credits: sql\`\${users.credits} + 100\` })
                .where(eq(users.id, session.metadata.userId));
            }
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })),
      [{ file: "app/api/webhooks/stripe-bad/route.ts", ruleId: "stripe/webhook-duplicate-risk" }],
    );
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

  it("exempts same-file subscription status sync helpers (inline retrieve and renamed sub var)", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe-inline/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          switch (event.type) {
            case "checkout.session.completed": {
              const session = event.data.object as any;
              if (session.mode === "subscription" && session.subscription) {
                const subscription = await stripe.subscriptions.retrieve(session.subscription);
                await upsertSubscription(subscription);
              }
              break;
            }
          }
          return Response.json({ ok: true });
        }
        async function upsertSubscription(subscription: any) {
          const data = { stripe_subscription_id: subscription.id, status: subscription.status };
          await supabase.from("subscriptions").upsert(data, { onConflict: "stripe_subscription_id" });
        }
      `,
      "app/api/webhooks/stripe-helper/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            if (!session.subscription) return Response.json({ error: "missing" }, { status: 400 });
            await createSubscription(session.subscription);
          }
          return Response.json({ ok: true });
        }
        async function createSubscription(subscriptionId: string) {
          const stripeSubscription = await stripe.subscriptions.retrieve(subscriptionId);
          await supabase.from("subscriptions").upsert({
            stripe_subscription_id: stripeSubscription.id,
            status: stripeSubscription.status,
          });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags subscription retrieve when status is not persisted or only logged", () => {
    const res = scanVirtualRepo({
      "app/api/webhooks/stripe-no-status/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            const subscription = await stripe.subscriptions.retrieve(session.subscription);
            await prisma.user.update({
              where: { id: session.metadata.userId },
              data: { stripeSubscriptionId: subscription.id, stripeCurrentPeriodEnd: new Date() },
            });
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe-log-only/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({ error: "missing" }, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            const subscription = await stripe.subscriptions.retrieve(session.subscription);
            console.log(subscription.status);
            await prisma.user.update({ where: { id: session.metadata.userId }, data: { plan: "pro" } });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.filter((f) => f.ruleId === "stripe/fulfill-unpaid-order").map((f) => f.file).sort(),
      [
        "app/api/webhooks/stripe-log-only/route.ts",
        "app/api/webhooks/stripe-no-status/route.ts",
      ],
    );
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

  it("lowers severity to medium when every detected checkout.sessions.create restricts payment_method_types to card", () => {
    const res = scanVirtualRepo({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST() {
          const session = await stripe.checkout.sessions.create({
            mode: "payment",
            payment_method_types: ["card"],
            line_items: [{ price: "price_123", quantity: 1 }],
            success_url: "https://app.test/ok",
          });
          return Response.json({ url: session.url });
        }
      `,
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
            await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata.userId);
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "stripe/fulfill-unpaid-order");
    assert.equal(res.findings[0]?.severity, "medium");
    assert.match(res.findings[0]?.note ?? "", /payment_method_types to \["card"\]/);
    assert.match(res.findings[0]?.note ?? "", /delayed payment methods/i);
  });

  it("keeps severity critical when any checkout.sessions.create omits payment_method_types or allows delayed methods", () => {
    const res = scanVirtualRepo({
      "app/api/checkout-a/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST() {
          const session = await stripe.checkout.sessions.create({
            mode: "payment",
            payment_method_types: ["card"],
            line_items: [{ price: "price_123", quantity: 1 }],
            success_url: "https://app.test/ok",
          });
          return Response.json({ url: session.url });
        }
      `,
      "app/api/checkout-b/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST() {
          const session = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price: "price_123", quantity: 1 }],
            success_url: "https://app.test/ok",
          });
          return Response.json({ url: session.url });
        }
      `,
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
            await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata.userId);
          }
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "stripe/fulfill-unpaid-order");
    assert.equal(res.findings[0]?.severity, "critical");
  });

  it("keeps severity critical when paymentLinks.create is present or checkout options variable is mutated", () => {
    const webhookFile = `
      import Stripe from "stripe";
      const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
      export async function POST(req: Request) {
        const raw = await req.text();
        const secret = process.env.STRIPE_WEBHOOK_SECRET;
        if (!secret) return Response.json({ error: "missing" }, { status: 500 });
        const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
        if (event.type === "checkout.session.completed") {
          const session = event.data.object as any;
          await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata.userId);
        }
        return Response.json({ ok: true });
      }
    `;

    const withPaymentLink = scanVirtualRepo({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST() {
          await stripe.checkout.sessions.create({
            mode: "payment",
            payment_method_types: ["card"],
            line_items: [{ price: "price_123", quantity: 1 }],
            success_url: "https://app.test/ok",
          });
          await stripe.paymentLinks.create({ line_items: [{ price: "price_123", quantity: 1 }] });
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe/route.ts": webhookFile,
    });
    assert.equal(withPaymentLink.findings[0]?.severity, "critical");

    const withMutatedParams = scanVirtualRepo({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST() {
          const params: any = {
            mode: "payment",
            payment_method_types: ["card"],
            line_items: [{ price: "price_123", quantity: 1 }],
            success_url: "https://app.test/ok",
          };
          params.payment_method_types.push("us_bank_account");
          await stripe.checkout.sessions.create(params);
          return Response.json({ ok: true });
        }
      `,
      "app/api/webhooks/stripe/route.ts": webhookFile,
    });
    assert.equal(withMutatedParams.findings[0]?.severity, "critical");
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

  it("recognizes is_premium and isPremium as billing writes in Stripe rules", () => {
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
            await supabase.from("profiles").update({ is_premium: true }).eq("id", session.metadata.userId);
          }
          return Response.json({ ok: true });
        }
      `,
      "app/checkout/success/page.tsx": `
        export default async function SuccessPage({ searchParams }: { searchParams: { session_id?: string } }) {
          if (searchParams.session_id) {
            await prisma.user.update({ where: { id: "u1" }, data: { isPremium: true } });
          }
          return <div>Done</div>;
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId).sort(),
      ["stripe/fulfill-from-success-url", "stripe/fulfill-unpaid-order"],
    );
  });
});
