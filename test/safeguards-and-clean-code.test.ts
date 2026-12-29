import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { formatTerminal } from "../src/reporters/terminal.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

function scanAll(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-review2-"));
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

describe("REVIEW-2 Section 1: handler styles & client input", () => {
  it("inspects withAuth(handler), export { POST } from, satisfies Handler, and next-safe-action parsedInput", () => {
    const res = scanAll({
      "app/api/a/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        async function handler(req: Request) {
          const { amount } = await req.json();
          return stripe.checkout.sessions.create({
            mode: "payment",
            line_items: [{ price_data: { currency: "usd", unit_amount: amount, product_data: { name: "A" } }, quantity: 1 }],
          });
        }
        export const POST = withAuth(handler);
      `,
      "lib/chat.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        export async function POST(req: Request) {
          const { model, messages } = await req.json();
          return streamText({ model: openai(model), messages }).toDataStreamResponse();
        }
      `,
      "app/api/chat/route.ts": `
        export { POST } from "@/lib/chat";
      `,
      "app/api/sat/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        type Handler = (req: Request) => Promise<Response>;
        export const POST = (async (req: Request) => {
          const { amount } = await req.json();
          await stripe.paymentIntents.create({ amount, currency: "usd" });
          return Response.json({ ok: true });
        }) satisfies Handler;
      `,
      "app/actions/buy.ts": `
        "use server";
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export const buyAction = authActionClient.action(async ({ parsedInput }: { parsedInput: { amount: number } }) => {
          return stripe.paymentIntents.create({ amount: parsedInput.amount, currency: "usd" });
        });
      `,
    });
    const priceIds = res.findings.filter((f) => f.ruleId === "billing/price-from-client");
    assert.equal(priceIds.length, 3);
    assert.ok(res.findings.some((f) => f.ruleId === "api/client-chosen-model"));
    assert.ok(res.findings.some((f) => f.ruleId === "api/paid-route-no-auth"));
  });

  it("catches reduce totals, for...of push, safeParse { data }, nested fields, unary +, inline await req.json(), and ternaries", () => {
    const res = scanAll({
      "app/api/reduce/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const total = items.reduce((s: number, i: any) => s + i.price * i.qty, 0);
          await stripe.paymentIntents.create({ amount: total, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/forof/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const line_items: any[] = [];
          for (const item of items) {
            line_items.push({ price_data: { currency: "usd", unit_amount: +item.price, product_data: { name: "X" } }, quantity: 1 });
          }
          await stripe.checkout.sessions.create({ mode: "payment", line_items });
          return Response.json({ ok: true });
        }
      `,
      "app/api/safeparse/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data } = Schema.safeParse(await req.json());
          await stripe.paymentIntents.create({ amount: data.amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/nested/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const body = await req.json();
          const { cart: { amount } } = body;
          await stripe.paymentIntents.create({ amount: body.vip ? amount : body.cart.amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
      "app/api/inline/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          await stripe.paymentIntents.create({ amount: (await req.json()).amount, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    const priceFindings = res.findings.filter((f) => f.ruleId === "billing/price-from-client");
    assert.equal(priceFindings.length, 5);
  });
});

describe("REVIEW-2 Section 1: safeguard bypasses rejected", () => {
  it("flags optional sig if/else JSON.parse, typeof/null checks, client role admin, unchecked helper getUser, outbound API_SECRET, logging payment_status, early-return event.type, and upsert increment", () => {
    const res = scanAll({
      "app/api/webhooks/stripe-a/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          const sig = req.headers.get("stripe-signature");
          let event: any;
          if (sig) {
            event = stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!);
          } else {
            event = JSON.parse(raw);
          }
          if (event.type !== "checkout.session.completed") return Response.json({ ok: true });
          const session = event.data.object;
          if (session.payment_status === "unpaid") console.log("pending");
          await supabase.from("profiles").upsert({ id: session.metadata.userId, credits: p.credits + 100 });
          return Response.json({ ok: true });
        }
      `,
      "app/api/portal/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { customerId, role } = await req.json();
          if (typeof customerId !== "string" || customerId == null) return Response.json({}, { status: 400 });
          if (role === "admin") {
            return Response.json(await stripe.billingPortal.sessions.create({ customer: customerId, return_url: "https://app.test" }));
          }
          return Response.json({});
        }
      `,
      "lib/get-user.ts": `
        export async function loadUser() {
          return supabase.auth.getUser();
        }
      `,
      "app/api/ai-a/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { loadUser } from "@/lib/get-user";
        export async function POST(req: Request) {
          await loadUser();
          const trace = req.headers.get("x-trace-id");
          await fetch("https://other.test", { headers: { Authorization: process.env.API_SECRET! } });
          const { prompt } = await req.json();
          const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt });
          return Response.json({ text, trace });
        }
      `,
    });
    const ids = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(ids.has("stripe/webhook-not-verified"));
    assert.ok(ids.has("stripe/fulfill-unpaid-order"));
    assert.ok(ids.has("stripe/webhook-duplicate-risk"));
    assert.ok(ids.has("billing/client-supplied-id"));
    assert.ok(ids.has("api/paid-route-no-auth"));
  });

  it("flags success page that only renders payment_status in JSX, and Next.js 16 await searchParams", () => {
    const res = scanAll({
      "app/checkout/success/page.tsx": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export default async function Page({ searchParams }: { searchParams: Promise<{ session_id?: string }> }) {
          const { session_id } = await searchParams;
          if (!session_id) return null;
          const session = await stripe.checkout.sessions.retrieve(session_id);
          await supabase.from("profiles").update({ plan: "pro" }).eq("id", session.metadata?.userId);
          return <p>{session.payment_status === "paid" ? "Paid" : "Pending"}</p>;
        }
      `,
      "app/dashboard/page.tsx": `
        export default async function Dashboard({ searchParams }: { searchParams: Promise<{ success?: string; userId?: string }> }) {
          const { success, userId } = await searchParams;
          if (success === "true") {
            await supabase.from("profiles").update({ plan: "pro" }).eq("id", userId);
          }
          return <div>Hi</div>;
        }
      `,
    });
    const successFindings = res.findings.filter((f) => f.ruleId === "stripe/fulfill-from-success-url");
    assert.equal(successFindings.length, 2);
  });

  it("flags double-spend with rpc('get_credits'), credits_remaining, createdAt gte, const ok, and !user.credits", () => {
    const res = scanAll({
      "lib/c1.ts": `
        export async function spend1(userId: string, cost: number) {
          const { data: credits_remaining } = await supabase.rpc("get_credits", { userId });
          const ok = credits_remaining >= cost;
          if (!ok) throw new Error("nope");
          await supabase.from("profiles").update({ credits_remaining: credits_remaining - cost }).eq("id", userId);
        }
      `,
      "lib/c2.ts": `
        export async function spend2(userId: string) {
          const user = await prisma.user.findUnique({ where: { id: userId } });
          if (!user?.credits) throw new Error("nope");
          await prisma.user.update({
            where: { id: userId, createdAt: { gte: new Date(0) } },
            data: { credits: { decrement: 1 } },
          });
        }
      `,
    });
    const ds = res.findings.filter((f) => f.ruleId === "billing/double-spend-credits");
    assert.equal(ds.length, 2);
  });

  it("catches client rpc('add_credits'), NEXT_PUBLIC_OPENAI_KEY, NEXT_PUBLIC_SUPABASE_SERVICE_KEY, sk-svcacct-, and 1-hop paid AI helper", () => {
    const fakeSvcAcct = "sk-svcacct-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890123456";
    const res = scanAll({
      "components/Bonus.tsx": `
        "use client";
        const k1 = process.env.NEXT_PUBLIC_OPENAI_KEY;
        const k2 = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_KEY;
        const k3 = "${fakeSvcAcct}";
        export async function bonus() {
          await supabase.rpc("add_credits", { amount: 500 });
          return [k1, k2, k3];
        }
      `,
      "lib/ai-helper.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function runPrompt(prompt: string) {
          return generateText({ model: openai("gpt-4o-mini"), prompt });
        }
      `,
      "app/api/ask/route.ts": `
        import { runPrompt } from "@/lib/ai-helper";
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          const out = await runPrompt(prompt);
          return Response.json(out);
        }
      `,
    });
    const ids = res.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("billing/browser-writable-credits"));
    assert.equal(ids.filter((id) => id === "keys/secret-exposed-to-client").length, 3);
    assert.ok(ids.includes("api/paid-route-no-auth"));
  });
});

describe("REVIEW-2 Section 2: clean code produces 0 critical findings (no suppressions)", () => {
  it("accepts standard Clerk, Auth.js, Supabase, Auth0, NextAuth, wrappers, barrels, and tsconfig paths", () => {
    const res = scanAll({
      "tsconfig.json": JSON.stringify({
        compilerOptions: { baseUrl: ".", paths: { "#auth/*": ["src/auth/*"] } },
      }),
      "src/auth/session.ts": `
        export async function requireSessionUser() {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) throw new Error("unauth");
          return user;
        }
      `,
      "src/auth/index.ts": `
        export { requireSessionUser } from "./session";
      `,
      "app/api/clerk1/route.ts": `
        import { auth } from "@clerk/nextjs/server";
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          await auth.protect();
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/clerk2/route.ts": `
        import { getAuth } from "@clerk/nextjs/server";
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          const { userId } = getAuth(req);
          if (!userId) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/authjs/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export const POST = auth(async (req: any) => {
          if (!req.auth) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        });
      `,
      "app/api/alias/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          const session = await auth();
          const user = session?.user;
          if (!user) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/chained/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          const user = (await supabase.auth.getUser()).data.user;
          if (!user) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/inline-auth/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          if (!(await auth()).userId) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/reassigned/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          let user;
          user = await currentUser();
          if (!user) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/auth0/route.ts": `
        import { getSession } from "@auth0/nextjs-auth0";
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          const session = await getSession();
          if (!session) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/nextauth/route.ts": `
        import { getToken } from "next-auth/jwt";
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          const token = await getToken({ req });
          if (!token) return Response.json({}, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/wrappers/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export const POST = withAuth({ role: "user" })(async (req: Request) => {
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        });
      `,
      "app/api/barrel/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { requireSessionUser } from "#auth/index";
        export async function POST(req: Request) {
          await requireSessionUser();
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("downgrades unknown auth-like helpers to medium instead of critical", () => {
    const res = scanAll({
      "app/api/custom/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          await ensureCustomAuth(req);
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.severity, "medium");
  });

  it("passes expense tracker, plant app, lesson_plans, budget app, scoped cart, multi-branch catch, DB ownership, pricing page, Prisma processedEvent, and imported Zod schema", () => {
    const res = scanAll({
      "app/api/expenses/route.ts": `
        export async function POST(req: Request) {
          const { amount, userId } = await req.json();
          await prisma.expense.create({ data: { amount, userId } });
          return Response.json({ ok: true });
        }
      `,
      "app/api/plants/route.ts": `
        export async function POST(req: Request) {
          const { id, name } = await req.json();
          await supabase.from("plants").update({ name }).eq("id", id);
          return Response.json({ ok: true });
        }
      `,
      "app/api/lessons/route.ts": `
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({}, { status: 401 });
          const { id, title } = await req.json();
          await supabase.from("lesson_plans").update({ title }).eq("id", id).eq("user_id", user.id);
          return Response.json({ ok: true });
        }
      `,
      "components/BankForm.tsx": `
        "use client";
        export async function addBank(balance: number) {
          await supabase.from("bank_accounts").insert({ name: "Checking", balance });
        }
      `,
      "app/api/safe-cart/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { items } = await req.json();
          const ids = items.map((item: any) => item.id);
          const products = await prisma.product.findMany({ where: { id: { in: ids } } });
          const line_items = products.map((item: any) => ({
            price_data: { currency: "usd", unit_amount: item.price * 100, product_data: { name: item.name } },
            quantity: 1,
          }));
          const s = await stripe.checkout.sessions.create({ mode: "payment", line_items });
          return Response.json({ url: s.url });
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const raw = await req.text();
          let event: any;
          try {
            event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, process.env.STRIPE_WEBHOOK_SECRET!);
          } catch (err: any) {
            if (err.type === "StripeSignatureVerificationError") {
              return Response.json({ error: "bad sig" }, { status: 400 });
            } else {
              return Response.json({ error: "error" }, { status: 400 });
            }
          }
          const seen = await prisma.processedEvent.findUnique({ where: { eventId: event.id } });
          if (seen) return Response.json({ ok: true });
          await prisma.creditLedger.create({ data: { amount: 100 } });
          return Response.json({ ok: true });
        }
      `,
      "app/api/cancel-sub/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({}, { status: 401 });
          const { stripeId } = await req.json();
          const sub = await prisma.subscription.findFirst({ where: { stripeId, userId: user.id } });
          if (!sub) return Response.json({}, { status: 404 });
          await stripe.subscriptions.cancel(stripeId);
          return Response.json({ ok: true });
        }
      `,
      "app/pricing/page.tsx": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export default async function Pricing({ searchParams }: { searchParams: { success?: string } }) {
          async function startSub() {
            "use server";
            return stripe.checkout.sessions.create({ mode: "subscription", line_items: [{ price: "price_123", quantity: 1 }] });
          }
          return searchParams.success ? "Subscribed!" : startSub;
        }
      `,
      "lib/chat-schema.ts": `
        import { z } from "zod";
        export const ChatBodySchema = z.object({
          model: z.enum(["gpt-4o-mini", "gpt-4.1-mini"]),
          prompt: z.string(),
        });
      `,
      "app/api/schema-chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { ChatBodySchema } from "@/lib/chat-schema";
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({}, { status: 401 });
          const { model, prompt } = ChatBodySchema.parse(await req.json());
          return Response.json(await generateText({ model: openai(model), prompt }));
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});

describe("REVIEW-2 Section 4: crash safety and Pages Router warning", () => {
  it("handles 8,000 terms inside amount: without stack overflow", () => {
    const hugeAmount = Array.from({ length: 8000 }, (_, i) => `${i}`).join(" + ") + " + body.amount";
    const res = scanAll({
      "app/api/pay/route.ts": `
        import Stripe from "stripe";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const body = await req.json();
          await stripe.paymentIntents.create({ amount: ${hugeAmount}, currency: "usd" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "billing/price-from-client");
  });

  it("skips a file that crashes the TS parser (10,000 nested brackets) without aborting", () => {
    const nested = "[".repeat(10000) + "]".repeat(10000);
    const res = scanAll({
      "lib/broken.ts": `export const x = ${nested};\n`,
      "lib/ok.ts": `export const y = 1;\n`,
    });
    assert.ok(res.coverage.filesScanned >= 1);
  });

  it("warns when Next.js is detected with 0 App Router handlers (Pages Router)", () => {
    const res = scanAll({
      "package.json": JSON.stringify({ dependencies: { next: "15.0.0", stripe: "^18.0.0" } }),
      "pages/api/webhook.ts": `export default function handler() {}\n`,
    });
    assert.equal(res.coverage.handlersChecked, 0);
    const out = formatTerminal(res);
    assert.match(out, /0 App Router handlers or Server Actions were checked/);
    assert.match(out, /Next\.js Pages Router/);
  });
});
