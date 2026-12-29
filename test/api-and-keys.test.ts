import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { API_RULES } from "../src/rules/api/index.js";
import { KEY_RULES } from "../src/rules/keys/index.js";

function scanVirtualRepo(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-api-keys-"));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(dir, relPath);
      mkdirSync(dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, content, "utf8");
    }
    return scanProject(dir, [...API_RULES, ...KEY_RULES]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("Rule 11: api/paid-route-no-auth", () => {
  it("flags an unauthenticated Vercel AI SDK route and lists it in route inventory", () => {
    const res = scanVirtualRepo({
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        export async function POST(req: Request) {
          const { messages } = await req.json();
          const result = streamText({ model: openai("gpt-4o-mini"), messages });
          return result.toDataStreamResponse();
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["api/paid-route-no-auth"],
    );
    assert.equal(res.routeInventory.length, 1);
    assert.deepEqual(res.routeInventory[0]?.providers, ["Vercel AI SDK"]);
  });

  it("flags bare Supabase getSession() with an explanatory note", () => {
    const res = scanVirtualRepo({
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          const { data: { session } } = await supabase.auth.getSession();
          if (!session) return Response.json({ error: "unauth" }, { status: 401 });
          const { prompt } = await req.json();
          const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt });
          return Response.json({ text });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["api/paid-route-no-auth"],
    );
    assert.match(res.findings[0]?.note ?? "", /getUser\(\) or getClaims\(\)/);
  });

  it("passes Supabase getClaims(), one-hop auth wrapper, Stripe webhook receipt, and cron secret", () => {
    const res = scanVirtualRepo({
      "lib/auth.ts": `
        export async function requireUser() {
          const { data, error } = await supabase.auth.getClaims();
          if (error || !data) throw new Error("unauthorized");
          return data.claims;
        }
      `,
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        import { requireUser } from "@/lib/auth";
        export async function POST(req: Request) {
          await requireUser();
          const { prompt } = await req.json();
          const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt });
          return Response.json({ text });
        }
      `,
      "app/api/webhooks/stripe/route.ts": `
        import Stripe from "stripe";
        import { Resend } from "resend";
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const raw = await req.text();
          const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, process.env.STRIPE_WEBHOOK_SECRET!);
          if (event.type === "invoice.paid") {
            await resend.emails.send({ from: "hi@app.test", to: "user@app.test", subject: "Receipt", html: "<p>Paid</p>" });
          }
          return Response.json({ ok: true });
        }
      `,
      "app/api/cron/digest/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function GET(req: Request) {
          if (req.headers.get("authorization") !== "Bearer " + process.env.CRON_SECRET) {
            return Response.json({ error: "forbidden" }, { status: 403 });
          }
          await resend.emails.send({ from: "hi@app.test", to: "team@app.test", subject: "Digest", html: "<p>Daily</p>" });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("flags generateImage, generateSpeech, and experimental_ functions imported from ai", () => {
    const res = scanVirtualRepo({
      "app/api/img/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateImage } from "ai";
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          const result = await generateImage({ model: openai.image("dall-e-3"), prompt });
          return Response.json(result);
        }
      `,
      "app/api/img-exp/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { experimental_generateImage as genImg } from "ai";
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          const result = await genImg({ model: openai.image("dall-e-3"), prompt });
          return Response.json(result);
        }
      `,
      "app/api/speech/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateSpeech } from "ai";
        export async function POST(req: Request) {
          const { text } = await req.json();
          const result = await generateSpeech({ model: openai.speech("tts-1"), text });
          return Response.json(result);
        }
      `,
      "app/api/speech-exp/route.ts": `
        import * as ai from "ai";
        import { openai } from "@ai-sdk/openai";
        export async function POST(req: Request) {
          const { text } = await req.json();
          const result = await ai.experimental_generateSpeech({ model: openai.speech("tts-1"), text });
          return Response.json(result);
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/img-exp/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/img/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/speech-exp/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/speech/route.ts", ruleId: "api/paid-route-no-auth" },
      ],
    );
  });

  it("ignores local functions sharing Vercel AI SDK names like embed when not imported from ai", () => {
    const res = scanVirtualRepo({
      "app/api/widget/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { tool } from "ai";
        function embed(url: string) {
          return { html: \`<iframe src="\${url}"></iframe>\`, provider: Boolean(openai && tool) };
        }
        const generateImage = (src: string) => ({ src });
        export async function POST(req: Request) {
          const { url } = await req.json();
          return Response.json({ a: embed(url), b: generateImage(url) });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("still flags legacy Vercel AI SDK calls via wrapAISDK, dynamic import, destructured namespace, and local re-export", () => {
    const res = scanVirtualRepo({
      "lib/ai.ts": `export { generateText } from "ai";\n`,
      "app/api/wrapped/route.ts": `
        import * as ai from "ai";
        import { openai } from "@ai-sdk/openai";
        const { generateText } = wrapAISDK(ai);
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/dynamic/route.ts": `
        import { openai } from "@ai-sdk/openai";
        export async function POST(req: Request) {
          const { generateText } = await import("ai");
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/destructured/route.ts": `
        import * as ai from "ai";
        import { openai } from "@ai-sdk/openai";
        const { generateText } = ai;
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
      "app/api/reexported/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "@/lib/ai";
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/destructured/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/dynamic/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/reexported/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/wrapped/route.ts", ruleId: "api/paid-route-no-auth" },
      ],
    );
  });

  it("flags unauthenticated routes calling a paid SDK through a same-file helper (including aliased generateText wrapper)", () => {
    const res = scanVirtualRepo({
      "app/api/helper-openai/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        async function callModel(prompt: string) {
          return openai.chat.completions.create({
            model: "gpt-4o-mini",
            messages: [{ role: "user", content: prompt }],
          });
        }
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return Response.json(await callModel(prompt));
        }
      `,
      "app/api/helper-alias-ai/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText as realGenerateText } from "ai";
        async function generateText(prompt: string) {
          return realGenerateText({ model: openai("gpt-4o-mini"), prompt });
        }
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return Response.json(await generateText(prompt));
        }
      `,
      "app/api/helper-send-dynamic-to/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        async function send(to: string, text: string) {
          return resend.emails.send({ from: "site@app.test", to, subject: "Notice", text });
        }
        export async function POST(req: Request) {
          const body = await req.json();
          await send(body.to, body.message);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/helper-alias-ai/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/helper-openai/route.ts", ruleId: "api/paid-route-no-auth" },
        { file: "app/api/helper-send-dynamic-to/route.ts", ruleId: "api/paid-route-no-auth" },
      ],
    );
  });

  it("allows same-file paid helpers when auth is checked in the route or helper, and ignores non-paid local generateText/embed or fixed-recipient contact helpers", () => {
    const res = scanVirtualRepo({
      "app/api/helper-auth-in-helper/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        async function callAuthed(prompt: string) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) throw new Error("unauthorized");
          return openai.chat.completions.create({
            model: "gpt-4o-mini",
            messages: [{ role: "user", content: prompt }],
          });
        }
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return Response.json(await callAuthed(prompt));
        }
      `,
      "app/api/helper-auth-in-route/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        async function callModel(prompt: string) {
          return openai.chat.completions.create({
            model: "gpt-4o-mini",
            messages: [{ role: "user", content: prompt }],
          });
        }
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({ error: "unauth" }, { status: 401 });
          const { prompt } = await req.json();
          return Response.json(await callModel(prompt));
        }
      `,
      "app/api/local-names/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { tool } from "ai";
        function generateText(x: string) { return x.toUpperCase() + String(Boolean(openai && tool)); }
        function embed(url: string) { return \`<iframe src="\${url}"></iframe>\`; }
        export async function POST(req: Request) {
          const { prompt, url } = await req.json();
          return Response.json({ text: generateText(prompt), html: embed(url) });
        }
      `,
      "app/api/contact-helper/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        async function notifyTeam(message: string) {
          return resend.emails.send({
            from: "site@app.test",
            to: "support@app.test",
            subject: "Contact",
            text: message,
          });
        }
        export async function POST(req: Request) {
          const { message } = await req.json();
          await notifyTeam(message);
          return Response.json({ ok: true });
        }
      `,
      "app/api/contact-helper-param/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        async function send(to: string, text: string) {
          return resend.emails.send({
            from: "site@app.test",
            to,
            subject: "Contact",
            text,
          });
        }
        export async function POST(req: Request) {
          const { message } = await req.json();
          await send("team@x.co", message);
          await send(process.env.CONTACT_EMAIL!, message);
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });
});

describe("Rule 12: api/client-chosen-model", () => {
  it("flags client-supplied model passed to Vercel AI SDK wrapper", () => {
    const res = scanVirtualRepo({
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({ error: "unauth" }, { status: 401 });
          const { model, messages } = await req.json();
          const result = streamText({ model: openai(model), messages });
          return result.toDataStreamResponse();
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["api/client-chosen-model"],
    );
  });

  it("passes when model is validated by module-level Zod z.enum or allowlist", () => {
    const res = scanVirtualRepo({
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { z } from "zod";
        const BodySchema = z.object({
          model: z.enum(["gpt-4o-mini", "gpt-4.1-mini"]),
          messages: z.array(z.any()),
        });
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({ error: "unauth" }, { status: 401 });
          const { model, messages } = BodySchema.parse(await req.json());
          const result = streamText({ model: openai(model), messages });
          return result.toDataStreamResponse();
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe("Rule 13: api/open-email-relay", () => {
  it("flags unauthenticated Resend route where caller controls both to and html", () => {
    const res = scanVirtualRepo({
      "app/api/send-email/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const { to, subject, message } = await req.json();
          await resend.emails.send({
            from: "hello@app.test",
            to: [to],
            subject,
            html: \`<p>\${message}</p>\`,
          });
          return Response.json({ ok: true });
        }
      `,
    });
    const ids = res.findings.map((f) => f.ruleId).sort();
    assert.deepEqual(ids, ["api/open-email-relay", "api/paid-route-no-auth"]);
  });

  it("does not cross-contaminate separate emails inside resend.batch.send([...])", () => {
    const res = scanVirtualRepo({
      "app/contact/actions.ts": `
        "use server";
        // nofreeride-ignore-file api/paid-route-no-auth -- public contact form
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function submitContact(formData: FormData) {
          const email = formData.get("email") as string;
          const name = formData.get("name") as string;
          await resend.batch.send([
            {
              from: "site@app.test",
              to: [email],
              subject: "We received your message",
              html: "<p>Thanks!</p>",
            },
            {
              from: "site@app.test",
              to: [process.env.CONTACT_EMAIL!],
              subject: \`New submission from \${name}\`,
              html: "<p>Notification</p>",
            },
          ]);
        }
      `,
    });
    assert.equal(res.findings.length, 0);
  });

  it("does not flag a contact form sending only to a fixed team address (without suppression)", () => {
    const res = scanVirtualRepo({
      "app/api/contact/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const { message } = await req.json();
          await resend.emails.send({
            from: "site@app.test",
            to: "support@app.test",
            subject: "Contact form",
            text: message,
          });
          return Response.json({ ok: true });
        }
      `,
    });
    assert.equal(res.findings.length, 0);
    assert.equal(res.suppressed.length, 0);
  });
});

describe("Rule 14: keys/secret-exposed-to-client", () => {
  it("flags NEXT_PUBLIC_ secret env vars and full-length literal keys", () => {
    const fakeStripeLive = "sk_live_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234";
    const res = scanVirtualRepo({
      "components/ChatBox.tsx": `
        "use client";
        const apiKey = process.env.NEXT_PUBLIC_OPENAI_API_KEY;
        export const stripeKey = "${fakeStripeLive}";
      `,
    });
    assert.equal(res.findings.length, 2);
    assert.ok(res.findings.every((f) => f.ruleId === "keys/secret-exposed-to-client"));
  });

  it("does not flag Stripe refund IDs (re_...) or non-public process.env in client code", () => {
    const res = scanVirtualRepo({
      "components/RefundStatus.tsx": `
        "use client";
        export const sampleRefundId = "re_1N2x3y4z5a6b7c8d9e0f1g2h";
        export const emptyInBrowser = process.env.OPENAI_API_KEY;
        export const publishable = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;
      `,
    });
    assert.equal(res.findings.length, 0);
  });
});
