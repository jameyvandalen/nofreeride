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

  it("flags client-controlled Prisma credits increment across credit field names on user table", () => {
    const res = scanVirtualRepo({
      "app/api/topup-credits/route.ts": `
        export async function POST(req: Request) {
          const body = await req.json();
          await prisma.user.update({
            where: { id: "user_1" },
            data: { credits: { increment: body.credits } },
          });
          return Response.json({ ok: true });
        }
      `,
      "app/api/topup-remaining-snake/route.ts": `
        export async function POST(req: Request) {
          const body = await req.json();
          await prisma.user.update({
            where: { id: "user_1" },
            data: { credits_remaining: { increment: body.credits } },
          });
          return Response.json({ ok: true });
        }
      `,
      "app/api/topup-remaining-camel/route.ts": `
        export async function POST(req: Request) {
          const body = await req.json();
          await prisma.user.update({
            where: { id: "user_1" },
            data: { creditsRemaining: { increment: body.credits } },
          });
          return Response.json({ ok: true });
        }
      `,
      "app/api/topup-amount-snake/route.ts": `
        export async function POST(req: Request) {
          const body = await req.json();
          await prisma.user.update({
            where: { id: "user_1" },
            data: { credit_amount: { increment: body.amount } },
          });
          return Response.json({ ok: true });
        }
      `,
      "app/api/topup-amount-camel/route.ts": `
        export async function POST(req: Request) {
          const body = await req.json();
          await prisma.user.update({
            where: { id: "user_1" },
            data: { creditAmount: { increment: body.amount } },
          });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 5);
    assert.ok(res.findings.every((f) => f.ruleId === "billing/price-from-client"));
  });

  it("allows non-credit increment like views and server-constant credit increment", () => {
    const res = scanVirtualRepo({
      "app/api/views/route.ts": `
        export async function POST(req: Request) {
          const body = await req.json();
          await prisma.post.update({
            where: { id: "post_1" },
            data: { views: { increment: body.n } },
          });
          await prisma.creditLedger.update({
            where: { id: "ledger_1" },
            data: { views: { increment: body.n } },
          });
          await prisma.user.update({
            where: { id: "user_1" },
            data: { credits: { increment: 100 } },
          });
          await supabase.from("journal_entries").insert({
            debit_amount: body.debit_amount,
            credit_amount: body.credit_amount,
          });
          await prisma.journalEntry.create({
            data: { debitAmount: body.debitAmount, creditAmount: body.creditAmount },
          });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("flags Server Action amounts parsed via Zod + Object.fromEntries(formData) or formData.get", () => {
    const res = scanVirtualRepo({
      "app/actions/from-entries.ts": `
        "use server";
        import Stripe from "stripe";
        import { z } from "zod";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const Schema = z.object({ amount: z.coerce.number() });
        export async function checkout(formData: FormData) {
          const { amount } = Schema.parse(Object.fromEntries(formData));
          await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: amount * 100, product_data: { name: "Credits" } }, quantity: 1 }],
            success_url: "https://app.test/ok",
          });
        }
      `,
      "app/actions/form-object.ts": `
        "use server";
        import Stripe from "stripe";
        import { z } from "zod";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const Schema = z.object({ amount: z.coerce.number() });
        export async function checkout(formData: FormData) {
          const data = Schema.parse({ amount: formData.get("amount") });
          await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: data.amount * 100, product_data: { name: "Credits" } }, quantity: 1 }],
            success_url: "https://app.test/ok",
          });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/actions/form-object.ts", ruleId: "billing/price-from-client" },
        { file: "app/actions/from-entries.ts", ruleId: "billing/price-from-client" },
      ],
    );
  });

  it("allows Server Action Zod + FormData when parsed planId is used for a server-side lookup or amount is hardcoded", () => {
    const res = scanVirtualRepo({
      "app/actions/safe-plan.ts": `
        "use server";
        import Stripe from "stripe";
        import { z } from "zod";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const PLANS: Record<string, { unitAmount: number }> = { pro: { unitAmount: 2900 } };
        const Schema = z.object({ planId: z.string() });
        export async function checkout(formData: FormData) {
          const { planId } = Schema.parse(Object.fromEntries(formData));
          const plan = PLANS[planId];
          if (!plan) throw new Error("bad plan");
          await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: plan.unitAmount, product_data: { name: "Pro" } }, quantity: 1 }],
            success_url: "https://app.test/ok",
          });
        }
        export async function checkoutMixed(formData: FormData) {
          const { amount } = Schema.parse({ amount: 500, planId: formData.get("planId") });
          await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: amount, product_data: { name: "Fixed" } }, quantity: 1 }],
            success_url: "https://app.test/ok",
          });
        }
        export async function checkoutServerTotal(formData: FormData) {
          const plan = PLANS["pro"]!;
          const data = Schema.parse({ planId: formData.get("planId"), total: plan.unitAmount });
          await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: data.total, product_data: { name: "Pro" } }, quantity: 1 }],
            success_url: "https://app.test/ok",
          });
        }
        export async function portalWithServerOverride(body: { planId: string; customerId?: string }) {
          const session = { user: { customerId: "cus_server" } };
          const { customerId } = Schema.parse({ ...body, customerId: session.user.customerId });
          await stripe.billingPortal.sessions.create({
            customer: customerId,
            return_url: "https://app.test/billing",
          });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("still flags client spread after a server override in Schema.parse", () => {
    const res = scanVirtualRepo({
      "app/actions/bad-spread.ts": `
        "use server";
        import Stripe from "stripe";
        import { z } from "zod";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const Schema = z.object({ customerId: z.string() });
        export async function portal(body: { customerId: string }) {
          const session = { user: { customerId: "cus_server" } };
          const { customerId } = Schema.parse({ customerId: session.user.customerId, ...body });
          await stripe.billingPortal.sessions.create({
            customer: customerId,
            return_url: "https://app.test/billing",
          });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["billing/client-supplied-id"],
    );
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

  it("flags non-atomic read-check-subtract on balances named tokens", () => {
    const res = scanVirtualRepo({
      "app/api/spend-tokens/route.ts": `
        export async function POST(req: Request) {
          const { cost } = await req.json();
          const { data: user } = await supabase
            .from("users")
            .select("tokens")
            .eq("id", userId)
            .single();
          if (!user || user.tokens < cost) {
            return Response.json({ error: "insufficient" }, { status: 402 });
          }
          await supabase.from("users").update({ tokens: user.tokens - cost }).eq("id", userId);
          return Response.json({ ok: true });
        }
      `,
      "lib/token-balance.ts": `
        export async function spendTokenBalance(userId: string, cost: number) {
          const row = await prisma.wallet.findUnique({ where: { id: userId } });
          if (!row || row.token_balance < cost) throw new Error("insufficient");
          await prisma.wallet.update({
            where: { id: userId },
            data: { token_balance: row.token_balance - cost },
          });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/spend-tokens/route.ts", ruleId: "billing/double-spend-credits" },
        { file: "lib/token-balance.ts", ruleId: "billing/double-spend-credits" },
      ],
    );
  });

  it("passes updates inside a Serializable transaction", () => {
    const res = scanVirtualRepo({
      "lib/serializable.ts": `
        import { Prisma } from "@prisma/client";
        export async function spendStringIso(userId: string, cost: number) {
          await prisma.$transaction(
            async (tx) => {
              const user = await tx.user.findUnique({ where: { id: userId } });
              if (!user || user.credits < cost) throw new Error("insufficient");
              await tx.user.update({
                where: { id: userId },
                data: { credits: user.credits - cost },
              });
            },
            { isolationLevel: "Serializable" },
          );
        }
        export async function spendEnumIso(userId: string, cost: number) {
          await prisma.$transaction(
            async (tx) => {
              const user = await tx.user.findUnique({ where: { id: userId } });
              if (!user || user.tokens < cost) throw new Error("insufficient");
              await tx.user.update({
                where: { id: userId },
                data: { tokens: user.tokens - cost },
              });
            },
            { isolationLevel: Prisma.TransactionIsolationLevel.Serializable },
          );
        }
        export async function spendDrizzleIso(userId: string, cost: number) {
          await db.transaction(
            async (tx) => {
              const user = await tx.select().from(users).where(eq(users.id, userId));
              if (!user || user.credits < cost) throw new Error("insufficient");
              await tx.update(users).set({ credits: user.credits - cost });
            },
            { isolationLevel: "serializable" },
          );
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags non-Serializable transactions, db instead of tx, singular consume_token, unrelated Serializable tx, and reads outside Serializable", () => {
    const res = scanVirtualRepo({
      "lib/default-tx.ts": `
        export async function spendDefaultTx(userId: string, cost: number) {
          await prisma.$transaction(async (tx) => {
            const user = await tx.user.findUnique({ where: { id: userId } });
            if (!user || user.credits < cost) throw new Error("insufficient");
            await tx.user.update({ where: { id: userId }, data: { credits: user.credits - cost } });
          });
        }
      `,
      "lib/unrelated-tx.ts": `
        export async function spendWithUnrelatedTx(userId: string, cost: number) {
          await prisma.$transaction(
            async (tx) => {
              await tx.auditLog.create({ data: { userId } });
            },
            { isolationLevel: "Serializable" },
          );
          const user = await prisma.user.findUnique({ where: { id: userId } });
          if (!user || user.credits < cost) throw new Error("insufficient");
          await prisma.user.update({ where: { id: userId }, data: { credits: user.credits - cost } });
        }
      `,
      "lib/read-outside-tx.ts": `
        export async function spendReadOutsideTx(userId: string, cost: number) {
          const user = await prisma.user.findUnique({ where: { id: userId } });
          if (!user || user.credits < cost) throw new Error("insufficient");
          await prisma.$transaction(
            async (tx) => {
              await tx.user.update({ where: { id: userId }, data: { credits: user.credits - cost } });
            },
            { isolationLevel: "Serializable" },
          );
        }
      `,
      "lib/write-uses-db.ts": `
        export async function spendWriteUsesDb(userId: string, cost: number) {
          await prisma.$transaction(
            async (tx) => {
              const user = await tx.user.findUnique({ where: { id: userId } });
              if (!user || user.credits < cost) throw new Error("insufficient");
              await prisma.user.update({ where: { id: userId }, data: { credits: user.credits - cost } });
            },
            { isolationLevel: "Serializable" },
          );
        }
      `,
      "lib/read-uses-db.ts": `
        export async function spendReadUsesDb(userId: string, cost: number) {
          await prisma.$transaction(
            async (tx) => {
              const user = await prisma.user.findUnique({ where: { id: userId } });
              if (!user || user.credits < cost) throw new Error("insufficient");
              await tx.user.update({ where: { id: userId }, data: { credits: user.credits - cost } });
            },
            { isolationLevel: "Serializable" },
          );
        }
      `,
      "lib/consume-token-rpc.ts": `
        export async function spendWithInviteTokenRpc(userId: string, cost: number) {
          await supabase.rpc("consume_token", { token: "abc" });
          const { data: user } = await supabase.from("users").select("credits").eq("id", userId).single();
          if (!user || user.credits < cost) throw new Error("insufficient");
          await supabase.from("users").update({ credits: user.credits - cost }).eq("id", userId);
        }
      `,
      "lib/raw-sql-serializable.ts": `
        export async function spendWithSeparateRawSql(userId: string, cost: number) {
          await db.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE");
          const user = await prisma.user.findUnique({ where: { id: userId } });
          if (!user || user.credits < cost) throw new Error("insufficient");
          await prisma.user.update({ where: { id: userId }, data: { credits: user.credits - cost } });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "lib/consume-token-rpc.ts", ruleId: "billing/double-spend-credits" },
        { file: "lib/default-tx.ts", ruleId: "billing/double-spend-credits" },
        { file: "lib/raw-sql-serializable.ts", ruleId: "billing/double-spend-credits" },
        { file: "lib/read-outside-tx.ts", ruleId: "billing/double-spend-credits" },
        { file: "lib/read-uses-db.ts", ruleId: "billing/double-spend-credits" },
        { file: "lib/unrelated-tx.ts", ruleId: "billing/double-spend-credits" },
        { file: "lib/write-uses-db.ts", ruleId: "billing/double-spend-credits" },
      ],
    );
  });

  it("flags unguarded Drizzle sql credit decrements and insufficient where guards", () => {
    const res = scanVirtualRepo({
      "app/api/drizzle-unguarded/route.ts": `
        import { eq, sql } from "drizzle-orm";
        export async function POST(req: Request) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < 1) return Response.json({ error: "insufficient" }, { status: 402 });
          await db.update(users).set({ credits: sql\`\${users.credits} - 1\` }).where(eq(users.id, userId));
          return Response.json({ ok: true });
        }
      `,
      "app/api/drizzle-gt-zero-ten/route.ts": `
        import { and, eq, gt, sql } from "drizzle-orm";
        export async function POST(req: Request) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < 10) return Response.json({ error: "insufficient" }, { status: 402 });
          await db
            .update(users)
            .set({ credits: sql\`\${users.credits} - 10\` })
            .where(and(eq(users.id, userId), gt(users.credits, 0)));
          return Response.json({ ok: true });
        }
      `,
      "app/api/drizzle-raw-gt-zero-ten/route.ts": `
        import { and, eq, sql } from "drizzle-orm";
        export async function POST(req: Request) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < 10) return Response.json({ error: "insufficient" }, { status: 402 });
          await db
            .update(users)
            .set({ credits: sql\`\${users.credits} - 10\` })
            .where(and(eq(users.id, userId), sql\`\${users.credits} > 0\`));
          return Response.json({ ok: true });
        }
      `,
      "app/api/drizzle-gt-zero-var/route.ts": `
        import { and, eq, gt, sql } from "drizzle-orm";
        export async function spend(userId: string, cost: number) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < cost) throw new Error("insufficient");
          await db
            .update(users)
            .set({ credits: sql\`\${users.credits} - \${cost}\` })
            .where(and(eq(users.id, userId), gt(users.credits, 0)));
        }
      `,
      "app/api/drizzle-guard-on-select/route.ts": `
        import { and, eq, gte, sql } from "drizzle-orm";
        export async function spend(userId: string, cost: number) {
          const [user] = await db
            .select()
            .from(users)
            .where(and(eq(users.id, userId), gte(users.credits, cost)));
          if (!user || user.credits < cost) throw new Error("insufficient");
          await db
            .update(users)
            .set({ credits: sql\`\${users.credits} - \${cost}\` })
            .where(eq(users.id, userId));
        }
      `,
    });
    assert.deepEqual(
      res.findings
        .map((f) => ({ file: f.file, ruleId: f.ruleId }))
        .sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/drizzle-gt-zero-ten/route.ts", ruleId: "billing/double-spend-credits" },
        { file: "app/api/drizzle-gt-zero-var/route.ts", ruleId: "billing/double-spend-credits" },
        { file: "app/api/drizzle-guard-on-select/route.ts", ruleId: "billing/double-spend-credits" },
        { file: "app/api/drizzle-raw-gt-zero-ten/route.ts", ruleId: "billing/double-spend-credits" },
        { file: "app/api/drizzle-unguarded/route.ts", ruleId: "billing/double-spend-credits" },
      ],
    );
  });

  it("passes atomic Drizzle sql decrements when the same update where clause covers the deducted amount", () => {
    const res = scanVirtualRepo({
      "lib/drizzle-safe.ts": `
        import { and, eq, gt, gte, sql } from "drizzle-orm";
        export async function spendOneGtZero(userId: string) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < 1) throw new Error("insufficient");
          await db
            .update(users)
            .set({ credits: sql\`\${users.credits} - 1\` })
            .where(and(eq(users.id, userId), gt(users.credits, 0)))
            .returning();
        }
        export async function spendCostGte(userId: string, cost: number) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < cost) throw new Error("insufficient");
          await db
            .update(users)
            .set({ credits: sql\`\${users.credits} - \${cost}\` })
            .where(and(eq(users.id, userId), gte(users.credits, cost)));
        }
        export async function spendCostRawSql(userId: string, cost: number) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < cost) throw new Error("insufficient");
          await db
            .update(users)
            .set({ credits: sql\`\${users.credits} - \${cost}\` })
            .where(and(eq(users.id, userId), sql\`\${users.credits} >= \${cost}\`));
        }
        export async function spendOneRawGtZero(userId: string) {
          const [user] = await db.select().from(users).where(eq(users.id, userId));
          if (!user || user.credits < 1) throw new Error("insufficient");
          await db
            .update(users)
            .set({ credits: sql<number>\`\${users.credits} - 1\` })
            .where(and(eq(users.id, userId), sql\`\${users.credits} > 0\`));
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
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

  it("flags is_premium and isPremium writes on user/profile/account tables and premium entitlement RPCs", () => {
    const res = scanVirtualRepo({
      "components/UpgradePremium.tsx": `
        "use client";
        import { doc, updateDoc } from "firebase/firestore";
        export function UpgradePremium({ userId, subId }: { userId: string; subId: string }) {
          async function upgradeSupabase() {
            await supabase.from("user_profiles").update({ is_premium: true }).eq("id", userId);
            await supabase.from("accounts").upsert({ isPremium: true });
            await supabase.rpc("set_user_premium", { uid: userId });
            await supabase.rpc("grant_premium_access", { uid: userId });
          }
          async function upgradeFirestore() {
            await updateDoc(doc(db, "users", userId), { isPremium: true });
            await updateDoc(doc(db, "users", userId, "subscriptions", subId), { isPremium: true });
          }
          return <button onClick={upgradeSupabase}>Upgrade</button>;
        }
      `,
    });
    assert.equal(res.findings.length, 6);
    assert.ok(res.findings.every((f) => f.ruleId === "billing/browser-writable-credits"));
  });

  it("does not flag is_premium on content tables, subcollections, template paths, or content RPCs", () => {
    const res = scanVirtualRepo({
      "components/ArticleForm.tsx": `
        "use client";
        import { doc, updateDoc } from "firebase/firestore";
        export function ArticleForm({ user, articleId, postId }: { user: { id: string }; articleId: string; postId: string }) {
          async function publish() {
            await supabase.from("articles").insert({ title: "Hello", is_premium: true, user_id: user.id });
            await supabase.from("user_posts").insert({ title: "Hello", is_premium: true });
            await supabase.from("team_templates").insert({ name: "T1", isPremium: true });
            await updateDoc(doc(db, "articles", articleId), { isPremium: true });
            await updateDoc(doc(db, "users", user.id, "posts", postId), { isPremium: true });
            await updateDoc(doc(db, \`articles/\${user.id}\`), { isPremium: true });
            await supabase.rpc("add_premium_article", { title: "Hello" });
          }
          return <button onClick={publish}>Publish</button>;
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});
