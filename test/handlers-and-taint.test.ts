import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { formatMarkdown } from "../src/reporters/markdown.js";
import { formatTerminal } from "../src/reporters/terminal.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

function scanAll(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-review-"));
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

describe("Issue 1: wrapped, re-exported, and inline server action handlers", () => {
  it("inspects wrapped POST handlers like withAuth(async (req) => ...)", () => {
    const res = scanAll({
      "app/api/checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export const POST = withAuth(async (req: Request) => {
          const { amount } = await req.json();
          const s = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: amount, product_data: { name: "X" } }, quantity: 1 }],
          });
          return Response.json({ url: s.url });
        });
      `,
    });
    assert.ok(res.findings.some((f) => f.ruleId === "billing/price-from-client"));
  });

  it("inspects local re-exported handlers `export { handler as POST }`", () => {
    const res = scanAll({
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        async function handler(req: Request) {
          const { messages } = await req.json();
          return streamText({ model: openai("gpt-4o-mini"), messages }).toDataStreamResponse();
        }
        export { handler as POST };
      `,
    });
    assert.ok(res.findings.some((f) => f.ruleId === "api/paid-route-no-auth"));
  });

  it("inspects inline use server actions inside a page component", () => {
    const res = scanAll({
      "app/billing/page.tsx": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export default function BillingPage() {
          async function openPortal(customerId: string) {
            "use server";
            return stripe.billingPortal.sessions.create({ customer: customerId, return_url: "https://app.test" });
          }
          return openPortal;
        }
      `,
    });
    assert.ok(res.findings.some((f) => f.ruleId === "billing/client-supplied-id"));
  });
});

describe("Issue 2: deeper client input tracking", () => {
  it("catches cart items.map, try/catch assignment, form.get, bracket access, Math.max, and non-req param", () => {
    const res = scanAll({
      "app/api/cart/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(r: Request) {
          let body: any;
          try { body = await r.json(); } catch { return Response.json({}, { status: 400 }); }
          const line_items = body.items.map((item: any) => ({
            price_data: { currency: "usd", unit_amount: Math.max(item.price * 100, 1), product_data: { name: item.name } },
            quantity: 1,
          }));
          const s = await stripe.checkout.sessions.create({ mode: "payment", line_items });
          return Response.json({ url: s.url });
        }
      `,
      "app/api/form-checkout/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(incoming: Request) {
          const form = await incoming.formData();
          const amt = Number(form.get("amount"));
          const s = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: amt, product_data: { name: "X" } }, quantity: 1 }],
          });
          return Response.json({ url: s.url });
        }
      `,
      "app/api/bracket/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const body = await req.json();
          const s = await stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: body["amount"], product_data: { name: "X" } }, quantity: 1 }],
          });
          return Response.json({ url: s.url });
        }
      `,
    });
    const priceFindings = res.findings.filter((f) => f.ruleId === "billing/price-from-client");
    assert.equal(priceFindings.length, 3);
  });
});

describe("Issue 3: fake or unrelated safeguards do not bypass rules", () => {
  it("flags console.log(event.id) and TODO idempotency comment in webhook", () => {
    const res = scanAll({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({}, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          // TODO: add idempotency later
          console.log(event.id);
          if (event.type === "checkout.session.completed") {
            const session = event.data.object as any;
            console.log(session.payment_status);
            await supabase.rpc("add_credits", { user_id: session.metadata.userId, amount: 100 });
          }
          return Response.json({ ok: true });
        }
      `,
    });
    const ids = res.findings.map((f) => f.ruleId).sort();
    assert.deepEqual(ids, ["stripe/fulfill-unpaid-order", "stripe/webhook-duplicate-risk"]);
  });

  it("flags try { constructEvent } catch { event = JSON.parse(raw) } bypass", () => {
    const res = scanAll({
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          let event: any;
          try {
            event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, process.env.STRIPE_WEBHOOK_SECRET!);
          } catch {
            event = JSON.parse(raw);
          }
          return Response.json({ id: event.id });
        }
      `,
    });
    assert.ok(res.findings.some((f) => f.ruleId === "stripe/webhook-not-verified"));
  });

  it("does not treat unrelated z.enum (role) as a model allowlist", () => {
    const res = scanAll({
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { z } from "zod";
        const Schema = z.object({
          role: z.enum(["user", "assistant"]),
          model: z.string(),
          prompt: z.string(),
        });
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({}, { status: 401 });
          const { model, prompt } = Schema.parse(await req.json());
          return streamText({ model: openai(model), prompt }).toDataStreamResponse();
        }
      `,
    });
    assert.deepEqual(res.findings.map((f) => f.ruleId), ["api/client-chosen-model"]);
  });

  it("flags unchecked getUser() and createClient() from a file that has getUser() elsewhere", () => {
    const res = scanAll({
      "lib/supabase.ts": `
        export async function createClient() { return {} as any; }
        export async function otherHelper() {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) throw new Error("unauth");
          return user;
        }
      `,
      "app/api/chat-a/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          await supabase.auth.getUser();
          const { prompt } = await req.json();
          const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt });
          return Response.json({ text });
        }
      `,
      "app/api/chat-b/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { createClient } from "@/lib/supabase";
        export async function POST(req: Request) {
          await createClient();
          const { prompt } = await req.json();
          const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt });
          return Response.json({ text });
        }
      `,
    });
    const noAuth = res.findings.filter((f) => f.ruleId === "api/paid-route-no-auth");
    assert.equal(noAuth.length, 2);
  });
});

describe("Issue 4: success URL retrieving session without checking payment_status", () => {
  it("flags success page that calls sessions.retrieve but ignores payment_status", () => {
    const res = scanAll({
      "app/checkout/success/page.tsx": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export default async function SuccessPage({ searchParams }: { searchParams: { session_id?: string } }) {
          if (searchParams.session_id) {
            const session = await stripe.checkout.sessions.retrieve(searchParams.session_id);
            await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata?.userId);
          }
          return "Thanks";
        }
      `,
    });
    assert.deepEqual(res.findings.map((f) => f.ruleId), ["stripe/fulfill-from-success-url"]);
    assert.match(res.findings[0]?.note ?? "", /payment_status/);
  });
});

describe("Issue 5: double-spend edge cases", () => {
  it("catches flipped comparison, nullish coalesce, temp variable, unrelated rpc, and Prisma arrow function", () => {
    const res = scanAll({
      "lib/credits-a.ts": `
        export async function spendA(userId: string, cost: number) {
          const user = await prisma.user.findUnique({ where: { id: userId } });
          if (cost > (user?.credits ?? 0)) throw new Error("nope");
          await supabase.rpc("log_usage", { userId });
          const next = user!.credits - cost;
          const items = [1].map((x) => x);
          await prisma.user.update({ where: { id: userId }, data: { credits: next } });
          return items;
        }
      `,
    });
    assert.deepEqual(res.findings.map((f) => f.ruleId), ["billing/double-spend-credits"]);
  });
});

describe("Issue 6: clean code does not trigger false findings", () => {
  it("passes same-file auth, ~/ alias, re-exported verified webhook, admin/ownership checks, prisma.messages.create, Drizzle onConflictDoNothing, and unrelated product/provider inserts", () => {
    const res = scanAll({
      "src/lib/stripe-webhook.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const secret = process.env.STRIPE_WEBHOOK_SECRET;
          if (!secret) return Response.json({}, { status: 500 });
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, secret);
          await db.insert(events).values({ id: event.id }).onConflictDoNothing();
          await db.insert(providers).values({ product: "a", process: "b" });
          return Response.json({ ok: true });
        }
      `,
      "src/app/api/webhooks/stripe/route.ts": `
        export { POST } from "~/lib/stripe-webhook";
      `,
      "src/app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        async function requireLocalUser() {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) throw new Error("unauth");
          return user;
        }
        export async function POST(req: Request) {
          await requireLocalUser();
          const { prompt } = await req.json();
          const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt });
          return Response.json({ text });
        }
      `,
      "src/app/api/admin/grant/route.ts": `
        export async function POST(req: Request) {
          await requireAdmin();
          const { userId } = await req.json();
          await supabase.rpc("add_credits", { p_user_id: userId, p_amount: 50 });
          return Response.json({ ok: true });
        }
      `,
      "src/app/api/self-check/route.ts": `
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({}, { status: 401 });
          const { userId } = await req.json();
          if (userId !== user.id) return Response.json({}, { status: 403 });
          await supabase.rpc("decrement_credits", { p_user_id: userId, p_amount: 1 });
          return Response.json({ ok: true });
        }
      `,
      "src/app/api/db-msg/route.ts": `
        export async function POST(req: Request) {
          const { text } = await req.json();
          await prisma.messages.create({ data: { text } });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});

describe("Issue 8 & smaller fixes: sb_secret_, deep expression, suppression details, CLI exits", () => {
  it("flags Supabase sb_secret_ keys and prints suppressed details in terminal/md", () => {
    const fakeSbSecret = "sb_secret_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234";
    const res = scanAll({
      "lib/db.ts": `
        export const k = "${fakeSbSecret}";
        // nofreeride-ignore keys/secret-exposed-to-client -- demo
        export const k2 = "${fakeSbSecret}";
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.suppressed.length, 1);
    const term = formatTerminal(res);
    const md = formatMarkdown(res);
    assert.match(term, /keys\/secret-exposed-to-client @ lib\/db\.ts:4/);
    assert.match(md, /`keys\/secret-exposed-to-client` @ `lib\/db\.ts:4`/);
  });

  it("handles an 8,000-term expression without crashing or overflowing the stack", () => {
    const hugeExpr = Array.from({ length: 8000 }, (_, i) => `${i}`).join(" + ");
    const res = scanAll({
      "lib/huge.ts": `export const total = ${hugeExpr};\n`,
    });
    assert.equal(res.coverage.filesScanned, 1);
    assert.equal(res.findings.length, 0);
  });

  it("exits with code 2 on multiple directories or an empty directory", () => {
    const cli = resolve("dist/cli/index.js");
    const emptyDir = mkdtempSync(join(tmpdir(), "nofreeride-empty-"));
    try {
      const emptyRun = spawnSync(process.execPath, [cli, emptyDir], { encoding: "utf8" });
      assert.equal(emptyRun.status, 2);
      assert.match(emptyRun.stderr, /no JS\/TS files found/);

      const multiRun = spawnSync(process.execPath, [cli, emptyDir, emptyDir], { encoding: "utf8" });
      assert.equal(multiRun.status, 2);
      assert.match(multiRun.stderr, /at most one target directory/);
    } finally {
      rmSync(emptyDir, { recursive: true, force: true });
    }
  });
});
