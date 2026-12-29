import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { BILLING_RULES } from "../src/rules/billing/index.js";

function scanVirtualRepo(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-billing-"));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(dir, relPath);
      mkdirSync(dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, content, "utf8");
    }
    return scanProject(dir, BILLING_RULES);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("Rule 7: billing/price-from-client", () => {
  it("flags client-supplied unit_amount in Stripe Checkout", () => {
    const res = scanVirtualRepo({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const body = await req.json();
          const session = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: body.amount * 100, product_data: { name: "Credits" } }, quantity: 1 }],
            success_url: "https://app.test/success",
          });
          return Response.json({ url: session.url });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/price-from-client"],
    );
  });

  it("allows passing priceId alone to Stripe Checkout", () => {
    const res = scanVirtualRepo({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { priceId } = await req.json();
          const session = await stripe.checkout.sessions.create({
            mode: "subscription",
            line_items: [{ price: priceId, quantity: 1 }],
            success_url: "https://app.test/success",
          });
          return Response.json({ url: session.url });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("flags priceId when separate client credits field is passed in metadata", () => {
    const res = scanVirtualRepo({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { priceId, credits } = await req.json();
          const session = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price: priceId, quantity: 1 }],
            metadata: { credits },
            success_url: "https://app.test/success",
          });
          return Response.json({ url: session.url });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/price-from-client"],
    );
  });

  it("allows server-side plan map lookup and ignores auth tokens", () => {
    const res = scanVirtualRepo({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PLANS: Record<string, { unitAmount: number }> = { pro: { unitAmount: 2900 } };
        export async function POST(req: Request) {
          const body = await req.json();
          const plan = PLANS[body.plan];
          if (!plan) return Response.json({ error: "bad plan" }, { status: 400 });
          const session = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: plan.unitAmount, product_data: { name: "Pro" } }, quantity: 1 }],
            success_url: "https://app.test/success",
          });
          await supabase.from("sessions").insert({ tokens: body.tokens });
          return Response.json({ url: session.url });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 8: billing/client-supplied-id", () => {
  it("flags client-supplied customerId in Stripe Billing Portal", () => {
    const res = scanVirtualRepo({
      "app/api/portal/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { customerId } = await req.json();
          const portal = await stripe.billingPortal.sessions.create({
            customer: customerId,
            return_url: "https://app.test/billing",
          });
          return Response.json({ url: portal.url });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/client-supplied-id"],
    );
  });

  it("flags charging credits to a client-supplied userId", () => {
    const res = scanVirtualRepo({
      "app/api/spend/route.ts": `
        export async function POST(req: Request) {
          const body = await req.json();
          await supabase.rpc("decrement_credits", { p_user_id: body.userId, p_amount: 1 });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/client-supplied-id"],
    );
  });

  it("passes when customerId and userId come from server auth and DB", () => {
    const res = scanVirtualRepo({
      "app/api/portal/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST() {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({ error: "unauth" }, { status: 401 });
          const { data: profile } = await supabase.from("profiles").select("stripe_customer_id").eq("id", user.id).single();
          const portal = await stripe.billingPortal.sessions.create({
            customer: profile.stripe_customer_id,
            return_url: "https://app.test/billing",
          });
          return Response.json({ url: portal.url });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 9: billing/double-spend-credits", () => {
  it("flags non-atomic read-check-subtract credit update in Supabase", () => {
    const res = scanVirtualRepo({
      "app/api/generate/route.ts": `
        export async function POST() {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({ error: "unauth" }, { status: 401 });
          const { data: profile } = await supabase.from("profiles").select("credits").eq("id", user.id).single();
          if (profile.credits < 1) {
            return Response.json({ error: "no credits" }, { status: 402 });
          }
          await supabase.from("profiles").update({ credits: profile.credits - 1 }).eq("id", user.id);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/double-spend-credits"],
    );
  });

  it("flags non-atomic read-check-subtract credit update in Prisma", () => {
    const res = scanVirtualRepo({
      "lib/credits.ts": `
        export async function spendCredit(userId: string, cost: number) {
          const user = await prisma.user.findUnique({ where: { id: userId } });
          if (!user || user.credits < cost) throw new Error("insufficient");
          await prisma.user.update({ where: { id: userId }, data: { credits: user.credits - cost } });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/double-spend-credits"],
    );
  });

  it("flags unguarded Prisma decrement after helper getCredits check", () => {
    const res = scanVirtualRepo({
      "lib/user-service.ts": `
        export const UserService = {
          async deductCredits(userId: string, amount: number) {
            const currentCredits = await this.getCredits(userId);
            if (currentCredits < amount) throw new Error("Insufficient credits");
            return await prisma.user.update({
              where: { id: userId },
              data: { credits: { decrement: amount } },
            });
          },
        };
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/double-spend-credits"],
    );
  });

  it("passes atomic Supabase RPC and Prisma conditional updateMany", () => {
    const res = scanVirtualRepo({
      "lib/credits.ts": `
        export async function spendViaRpc(userId: string) {
          const { data } = await supabase.rpc("decrement_credits", { p_user_id: userId, p_amount: 1 });
          return data;
        }
        export async function spendViaPrisma(userId: string, cost: number) {
          return prisma.user.updateMany({
            where: { id: userId, credits: { gte: cost } },
            data: { credits: { decrement: cost } },
          });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 10: billing/browser-writable-credits", () => {
  it("flags updating credits directly from a use client component", () => {
    const res = scanVirtualRepo({
      "components/UpgradeButton.tsx": `
        "use client";
        export function UpgradeButton({ userId }: { userId: string }) {
          async function handleClick() {
            await supabase.from("profiles").update({ credits: 9999, plan: "pro" }).eq("id", userId);
          }
          return <button onClick={handleClick}>Upgrade</button>;
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/browser-writable-credits"],
    );
  });

  it("does not flag read-only queries, fetch calls, or React state in use client", () => {
    const res = scanVirtualRepo({
      "components/UpgradeButton.tsx": `
        "use client";
        import { useState } from "react";
        export function UpgradeButton({ userId }: { userId: string }) {
          const [plan, setPlan] = useState("free");
          async function load() {
            const { data } = await supabase.from("profiles").select("credits, plan").eq("id", userId).single();
            if (data) setPlan(data.plan);
          }
          async function upgrade() {
            await fetch("/api/checkout", { method: "POST", body: JSON.stringify({ plan: "pro" }) });
          }
          return <button onClick={upgrade}>{plan}</button>;
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});
