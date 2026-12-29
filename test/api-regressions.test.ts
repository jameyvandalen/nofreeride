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
