import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { scanProject } from "../src/core/runner.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

function scanAll(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-api-reg-"));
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

describe("Fix 1: multiline model allowlist validators", () => {
  it("allows split-line z.enum, v.picklist, and yup.string().oneOf on the model field", () => {
    const res = scanAll({
      "app/api/chat-zod/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { z } from "zod";
        const schema = z.object({
          model: z
            .enum(["gpt-4o-mini", "gpt-4.1-mini"])
            .default("gpt-4o-mini"),
          prompt: z.string(),
        });
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { model, prompt } = schema.parse(await req.json());
          return streamText({ model: openai(model), prompt }).toDataStreamResponse();
        }
      `,
      "app/api/chat-valibot/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import * as v from "valibot";
        const schema = v.object({
          model: v
            .picklist(["gpt-4o-mini", "gpt-4.1-mini"]),
          prompt: v.string(),
        });
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { model, prompt } = schema.parse(await req.json());
          return streamText({ model: openai(model), prompt }).toDataStreamResponse();
        }
      `,
      "app/api/chat-yup/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import * as yup from "yup";
        const schema = yup.object({
          model: yup
            .string()
            .oneOf(["gpt-4o-mini", "gpt-4.1-mini"]),
          prompt: yup.string(),
        });
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { model, prompt } = schema.parse(await req.json());
          return streamText({ model: openai(model), prompt }).toDataStreamResponse();
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("still flags split-line z.enum on an unrelated field when model is z.string()", () => {
    const res = scanAll({
      "app/api/chat-bad/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { z } from "zod";
        const schema = z.object({
          role: z
            .enum(["user", "assistant"])
            .default("user"),
          model: z.string(),
          prompt: z.string(),
        });
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response("", { status: 401 });
          const { model, prompt } = schema.parse(await req.json());
          return streamText({ model: openai(model), prompt }).toDataStreamResponse();
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => f.ruleId),
      ["api/client-chosen-model"],
    );
  });
});

describe("Fix 2: custom login wrappers downgrade to medium without hiding critical issues", () => {
  it("downgrades a barrel-exported custom login wrapper with getSession/unauthorized to medium", () => {
    const res = scanAll({
      "lib/auth/utils.ts": `
        export const getSession = async () => getServerSession(authOptions);
      `,
      "lib/auth/workspace.ts": `
        import { getSession } from "./utils";
        export const withWorkspace = (handler: any) => async (req: Request) => {
          const session = await getSession();
          if (!session?.user?.id) throw new ApiError({ code: "unauthorized" });
          return handler({ req, session });
        };
      `,
      "lib/auth/index.ts": `
        export * from "./workspace";
      `,
      "app/api/ai/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { withWorkspace } from "@/lib/auth";
        export const POST = withWorkspace(async ({ req }: any) => {
          const { prompt } = await req.json();
          return streamText({ model: openai("gpt-4o-mini"), prompt }).toDataStreamResponse();
        });
      `,
    });
    assert.equal(res.findings.length, 1, JSON.stringify(res.findings, null, 2));
    assert.equal(res.findings[0]?.ruleId, "api/paid-route-no-auth");
    assert.equal(res.findings[0]?.severity, "medium");
  });

  it("keeps logging-only wrappers critical", () => {
    const res = scanAll({
      "lib/logging.ts": `
        export const withLogging = (handler: any) => async (req: Request) => {
          console.log(req.url);
          return handler(req);
        };
      `,
      "app/api/ai/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { withLogging } from "@/lib/logging";
        export const POST = withLogging(async (req: Request) => {
          const { prompt } = await req.json();
          return streamText({ model: openai("gpt-4o-mini"), prompt }).toDataStreamResponse();
        });
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "api/paid-route-no-auth");
    assert.equal(res.findings[0]?.severity, "critical");
  });

  it("keeps wrappers mentioning unauthorized only in comments or console.log critical", () => {
    const res = scanAll({
      "lib/comment-log.ts": `
        export const withTrace = (handler: any) => async (req: Request) => {
          // TODO: reject unauthorized callers with 401
          console.log("unauthorized check skipped", 401);
          return handler(req);
        };
      `,
      "app/api/ai/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { withTrace } from "@/lib/comment-log";
        export const POST = withTrace(async (req: Request) => {
          const { prompt } = await req.json();
          return streamText({ model: openai("gpt-4o-mini"), prompt }).toDataStreamResponse();
        });
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "api/paid-route-no-auth");
    assert.equal(res.findings[0]?.severity, "critical");
  });

  it("keeps routes with no wrapper and no login check critical", () => {
    const res = scanAll({
      "app/api/ai/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return streamText({ model: openai("gpt-4o-mini"), prompt }).toDataStreamResponse();
        }
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "api/paid-route-no-auth");
    assert.equal(res.findings[0]?.severity, "critical");
  });

  it("keeps wrappers around bare supabase.auth.getSession() critical with its note", () => {
    const res = scanAll({
      "lib/supa-wrapper.ts": `
        export const withSession = (handler: any) => async (req: Request) => {
          const { data: { session } } = await supabase.auth.getSession();
          if (!session) return new Response("unauthorized", { status: 401 });
          return handler(req, session);
        };
      `,
      "app/api/ai/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { streamText } from "ai";
        import { withSession } from "@/lib/supa-wrapper";
        export const POST = withSession(async (req: Request) => {
          const { prompt } = await req.json();
          return streamText({ model: openai("gpt-4o-mini"), prompt }).toDataStreamResponse();
        });
      `,
    });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0]?.ruleId, "api/paid-route-no-auth");
    assert.equal(res.findings[0]?.severity, "critical");
    assert.match(res.findings[0]?.note ?? "", /getSession\(\)/);
  });
});

describe("Fix 3: custom auth helpers like getCurrentMember() downgrade to medium when guarded", () => {
  it("downgrades guarded getCurrentMember() and requireMember() to medium", () => {
    const res = scanAll({
      "lib/member-auth.ts": `
        import { cookies } from "next/headers";
        export async function getCurrentMember() {
          const token = (await cookies()).get("session_id")?.value;
          if (!token) return null;
          return prisma.member.findFirst({ where: { sessionToken: token } });
        }
      `,
      "app/api/generate/route.ts": `
        import { getCurrentMember } from "@/lib/member-auth";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const member = await getCurrentMember();
          if (!member) return Response.json({ error: "unauthorized" }, { status: 401 });
          const result = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
          return Response.json(result);
        }
      `,
      "app/api/require-member/route.ts": `
        import { requireMember } from "@/lib/ext-member";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          await requireMember();
          const result = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
          return Response.json(result);
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId, severity: f.severity })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/generate/route.ts", ruleId: "api/paid-route-no-auth", severity: "medium" },
        { file: "app/api/require-member/route.ts", ruleId: "api/paid-route-no-auth", severity: "medium" },
      ],
    );
  });

  it("keeps unguarded getCurrentMember(), non-auth helpers, and bare Supabase getSession() critical", () => {
    const res = scanAll({
      "app/api/unguarded/route.ts": `
        import { getCurrentMember } from "@/lib/ext-member";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          await getCurrentMember();
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/profile-lookup/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const body = await req.json();
          const profile = await getMemberProfile(body.id);
          if (!profile) return Response.json({ error: "missing" }, { status: 404 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/plan-lookup/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const plan = await getCurrentPlan();
          if (!plan) return Response.json({ error: "missing" }, { status: 404 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/require-member-id/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const body = await req.json();
          const id = requireMemberId(body);
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: id }] }));
        }
      `,
      "app/api/require-account-name/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const body = await req.json();
          const name = requireAccountName(body.name);
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: name }] }));
        }
      `,
      "lib/bad-member-auth.ts": `
        export async function getCurrentMember() {
          const { data: { session } } = await supabase.auth.getSession();
          return session?.user ?? null;
        }
      `,
      "app/api/supa-member/route.ts": `
        import { getCurrentMember } from "@/lib/bad-member-auth";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const member = await getCurrentMember();
          if (!member) return Response.json({ error: "unauthorized" }, { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.deepEqual(
      res.findings.map((f) => ({ file: f.file, ruleId: f.ruleId, severity: f.severity })).sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/plan-lookup/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/profile-lookup/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/require-account-name/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/require-member-id/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/supa-member/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/unguarded/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
      ],
    );
  });
});

describe("jose jwtVerify helpers and monorepo/two-hop getSession", () => {
  it("accepts a guarded getSession helper built on jose jwtVerify and direct jwtVerify checks", () => {
    const res = scanAll({
      "lib/session.ts": `
        import { cookies } from "next/headers";
        import { jwtVerify } from "jose";
        const secret = new TextEncoder().encode(process.env.SESSION_SECRET);
        export async function getSession() {
          const token = (await cookies()).get("session")?.value;
          if (!token) return null;
          try {
            const { payload } = await jwtVerify(token, secret);
            return payload;
          } catch {
            return null;
          }
        }
        export async function requireJwtSession() {
          const token = (await cookies()).get("session")?.value;
          if (!token) throw new Error("unauthorized");
          const { payload } = await jwtVerify(token, secret);
          return payload;
        }
      `,
      "app/api/helper-guarded/route.ts": `
        import { getSession } from "@/lib/session";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const session = await getSession();
          if (!session) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/helper-throwing/route.ts": `
        import { requireJwtSession } from "@/lib/session";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          await requireJwtSession();
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/direct-try-catch/route.ts": `
        import { jwtVerify } from "jose";
        import OpenAI from "openai";
        const openai = new OpenAI();
        const secret = new TextEncoder().encode(process.env.SESSION_SECRET);
        export async function POST(req: Request) {
          const token = req.headers.get("authorization")?.slice(7) ?? "";
          try {
            await jwtVerify(token, secret);
          } catch {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("keeps unguarded jwtVerify getSession, swallowed jwtVerify, and decodeJwt critical", () => {
    const res = scanAll({
      "lib/session.ts": `
        import { cookies } from "next/headers";
        import { jwtVerify, decodeJwt } from "jose";
        const secret = new TextEncoder().encode(process.env.SESSION_SECRET);
        export async function getSession() {
          const token = (await cookies()).get("session")?.value;
          if (!token) return null;
          try {
            const { payload } = await jwtVerify(token, secret);
            return payload;
          } catch {
            return null;
          }
        }
        export async function getDecodedSession() {
          const token = (await cookies()).get("session")?.value;
          if (!token) return null;
          return decodeJwt(token);
        }
      `,
      "app/api/unguarded-helper/route.ts": `
        import { getSession } from "@/lib/session";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          await getSession();
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/swallowed/route.ts": `
        import { jwtVerify } from "jose";
        import OpenAI from "openai";
        const openai = new OpenAI();
        const secret = new TextEncoder().encode(process.env.SESSION_SECRET);
        export async function POST(req: Request) {
          const token = req.headers.get("authorization")?.slice(7) ?? "";
          try {
            await jwtVerify(token, secret);
          } catch {
            console.error("bad token");
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/decode-direct/route.ts": `
        import { decodeJwt } from "jose";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const token = req.headers.get("authorization")?.slice(7) ?? "";
          const payload = decodeJwt(token);
          if (!payload) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/decode-helper/route.ts": `
        import { getDecodedSession } from "@/lib/session";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const session = await getDecodedSession();
          if (!session) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.deepEqual(
      res.findings
        .map((f) => ({ file: f.file, ruleId: f.ruleId, severity: f.severity }))
        .sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/decode-direct/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/decode-helper/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/swallowed/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/unguarded-helper/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
      ],
    );
  });

  it("downgrades guarded monorepo @repo/auth getSession and two-hop getSession -> decrypt to medium", () => {
    const res = scanAll({
      "lib/crypto.ts": `
        import { jwtVerify } from "jose";
        const secret = new TextEncoder().encode(process.env.SESSION_SECRET);
        export async function decrypt(token: string) {
          const { payload } = await jwtVerify(token, secret);
          return payload;
        }
      `,
      "lib/session.ts": `
        import { cookies } from "next/headers";
        import { decrypt } from "./crypto";
        export async function getSession() {
          const cookie = (await cookies()).get("session")?.value;
          if (!cookie) return null;
          return decrypt(cookie);
        }
      `,
      "app/api/monorepo-session/route.ts": `
        import { getSession } from "@repo/auth";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const session = await getSession();
          if (!session) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/monorepo-user/route.ts": `
        import { getCurrentUser } from "@repo/auth";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const user = await getCurrentUser();
          if (!user) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/two-hop/route.ts": `
        import { getSession } from "@/lib/session";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const session = await getSession();
          if (!session) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/monorepo-unguarded/route.ts": `
        import { getSession } from "@repo/auth";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          await getSession();
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.deepEqual(
      res.findings
        .map((f) => ({ file: f.file, ruleId: f.ruleId, severity: f.severity }))
        .sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/monorepo-session/route.ts", ruleId: "api/paid-route-no-auth", severity: "medium" },
        { file: "app/api/monorepo-unguarded/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/monorepo-user/route.ts", ruleId: "api/paid-route-no-auth", severity: "medium" },
        { file: "app/api/two-hop/route.ts", ruleId: "api/paid-route-no-auth", severity: "medium" },
      ],
    );
  });
});

describe("custom secret header checks in paid routes", () => {
  it("accepts fail-closed inbound header checks against secret env vars including next/headers", () => {
    const res = scanAll({
      "app/api/internal-key/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const key = req.headers.get("x-internal-key");
          if (!key || key !== process.env.INTERNAL_API_KEY) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/service-role/route.ts": `
        import { Resend } from "resend";
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function POST(req: Request) {
          const authHeader = req.headers.get("authorization");
          if (authHeader !== \`Bearer \${process.env.SUPABASE_SERVICE_ROLE_KEY}\`) {
            return new Response("Unauthorized", { status: 401 });
          }
          const { to, html } = await req.json();
          await resend.emails.send({ from: "hi@example.com", to, subject: "Hi", html });
          return Response.json({ ok: true });
        }
      `,
      "app/api/next-headers/route.ts": `
        import { headers } from "next/headers";
        import OpenAI from "openai";
        const openai = new OpenAI();
        const EXPECTED_TOKEN = process.env.WORKER_AUTH_TOKEN;
        export async function POST() {
          const h = await headers();
          if (h.get("x-worker-token") !== EXPECTED_TOKEN) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/inline-next-headers/route.ts": `
        import { headers } from "next/headers";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          if ((await headers()).get("x-admin-password") !== process.env.ADMIN_PASSWORD) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
  });

  it("rejects spoofable headers, non-secret or public env names, fail-open &&, and backwards === guards", () => {
    const res = scanAll({
      "app/api/origin-url/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          if (req.headers.get("origin") !== process.env.APP_URL) {
            return new Response("", { status: 403 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/spoofable-header/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          if (req.headers.get("x-forwarded-host") !== process.env.INTERNAL_API_KEY) {
            return new Response("", { status: 403 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/keycloak-url/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          if (req.headers.get("x-api-key") !== process.env.KEYCLOAK_URL) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/public-key/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          if (req.headers.get("x-api-key") !== process.env.STRIPE_PUBLIC_KEY) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/anon-key/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          if (req.headers.get("x-api-key") !== process.env.SUPABASE_ANON_KEY) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/fail-open-and/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const key = req.headers.get("x-api-key");
          if (key && key !== process.env.INTERNAL_API_KEY) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/backwards-eq/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const key = req.headers.get("x-api-key");
          if (key === process.env.INTERNAL_API_KEY) {
            return new Response("Unauthorized", { status: 401 });
          }
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.deepEqual(
      res.findings
        .map((f) => ({ file: f.file, ruleId: f.ruleId, severity: f.severity }))
        .sort((a, b) => a.file.localeCompare(b.file)),
      [
        { file: "app/api/anon-key/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/backwards-eq/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/fail-open-and/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/keycloak-url/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/origin-url/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/public-key/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
        { file: "app/api/spoofable-header/route.ts", ruleId: "api/paid-route-no-auth", severity: "critical" },
      ],
    );
  });
});

describe("proxy.ts and middleware.ts notes on paid routes without inline auth", () => {
  it("keeps severity and adds a neutral note when proxy.ts or middleware.ts is present", () => {
    const withProxy = scanAll({
      "proxy.ts": `
        import { clerkMiddleware } from "@clerk/nextjs/server";
        export default clerkMiddleware();
      `,
      "app/api/chat/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.equal(withProxy.findings.length, 1);
    assert.equal(withProxy.findings[0]?.severity, "critical");
    assert.equal(
      withProxy.findings[0]?.note,
      "proxy.ts was found; check whether it protects this route.",
    );

    const withSrcMiddleware = scanAll({
      "src/middleware.ts": `
        export function middleware() {}
      `,
      "src/app/api/chat/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.equal(withSrcMiddleware.findings.length, 1);
    assert.equal(withSrcMiddleware.findings[0]?.severity, "critical");
    assert.equal(
      withSrcMiddleware.findings[0]?.note,
      "src/middleware.ts was found; check whether it protects this route.",
    );

    const withoutBoundary = scanAll({
      "app/api/chat/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    assert.equal(withoutBoundary.findings.length, 1);
    assert.equal(withoutBoundary.findings[0]?.note, undefined);
  });

  it("appends the boundary note to existing getSession() and unknown-helper notes instead of replacing them", () => {
    const res = scanAll({
      "proxy.ts": `
        import { clerkMiddleware } from "@clerk/nextjs/server";
        export default clerkMiddleware();
      `,
      "app/api/supa/route.ts": `
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const { data: { session } } = await supabase.auth.getSession();
          if (!session) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
      "app/api/unknown/route.ts": `
        import { getSession } from "@repo/auth";
        import OpenAI from "openai";
        const openai = new OpenAI();
        export async function POST() {
          const session = await getSession();
          if (!session) return new Response("Unauthorized", { status: 401 });
          return Response.json(await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] }));
        }
      `,
    });
    const byFile = new Map(res.findings.map((f) => [f.file, f]));
    assert.equal(byFile.get("app/api/supa/route.ts")?.severity, "critical");
    assert.match(byFile.get("app/api/supa/route.ts")?.note ?? "", /Supabase getSession\(\)/);
    assert.match(
      byFile.get("app/api/supa/route.ts")?.note ?? "",
      /proxy\.ts was found; check whether it protects this route\./,
    );

    assert.equal(byFile.get("app/api/unknown/route.ts")?.severity, "medium");
    assert.match(byFile.get("app/api/unknown/route.ts")?.note ?? "", /unrecognized auth-like helper/);
    assert.match(
      byFile.get("app/api/unknown/route.ts")?.note ?? "",
      /proxy\.ts was found; check whether it protects this route\./,
    );
  });
});
