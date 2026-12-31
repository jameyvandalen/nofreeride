import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { V1_RULES } from "../src/core/rules-meta.js";
import { scanProject } from "../src/core/runner.js";
import { applySuppressions, parseSuppressions } from "../src/core/suppressions.js";
import type { Finding, ScanResult } from "../src/core/types.js";
import { detectStack } from "../src/detector/index.js";
import { formatJson } from "../src/reporters/json.js";
import { formatMarkdown } from "../src/reporters/markdown.js";
import { formatTerminal } from "../src/reporters/terminal.js";
import { V1_RULE_IMPLEMENTATIONS } from "../src/rules/index.js";

describe("rule metadata", () => {
  it("defines 15 unique v1 rules", () => {
    assert.equal(V1_RULES.length, 15);
    const ids = new Set(V1_RULES.map((r) => r.id));
    assert.equal(ids.size, 15);
  });
});

describe("suppressions", () => {
  it("tracks line and file ignores and returns suppressed count", () => {
    const fileA = "app/api/webhooks/stripe/route.ts";
    const fileB = "app/api/chat/route.ts";
    const suppMap = new Map([
      [fileA, parseSuppressions("// nofreeride-ignore stripe/webhook-not-verified -- test")],
      [fileB, parseSuppressions("/* nofreeride-ignore-file api/paid-route-no-auth -- internal */")],
    ]);

    const findings: Finding[] = [
      {
        ruleId: "stripe/webhook-not-verified",
        title: "No Stripe signature check found in webhook route",
        severity: "critical",
        category: "webhook",
        file: fileA,
        line: 2,
        column: 1,
        risk: "test",
        fix: "test",
      },
      {
        ruleId: "api/paid-route-no-auth",
        title: "Paid API route has no detected auth or signature check",
        severity: "critical",
        category: "paid-api",
        file: fileB,
        line: 10,
        column: 1,
        risk: "test",
        fix: "test",
      },
    ];

    const res = applySuppressions(findings, suppMap);
    assert.equal(res.active.length, 0);
    assert.equal(res.suppressed.length, 2);
    assert.equal(res.suppressed[0]?.reason, "test");
    assert.equal(res.suppressed[1]?.scope, "file");
  });
});

describe("stack detector & clean run coverage", () => {
  it("detects Next.js 16 proxy.ts, Stripe, Supabase, and Vercel AI SDK", () => {
    const dir = mkdtempSync(join(tmpdir(), "nofreeride-test-"));
    try {
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({
          dependencies: {
            next: "16.0.0",
            stripe: "^18.0.0",
            "@supabase/supabase-js": "^2.0.0",
            ai: "^4.0.0",
          },
        }),
      );
      writeFileSync(join(dir, "proxy.ts"), "export function proxy() {}\n");

      const stack = detectStack(dir);
      assert.equal(stack.nextjs, true);
      assert.equal(stack.nextBoundaryFile, "proxy.ts");
      assert.equal(stack.stripe, true);
      assert.equal(stack.supabase, true);
      assert.equal(stack.vercelAiSdk, true);
      assert.equal(stack.resend, false);

      const scan = scanProject(dir, []);
      const output = formatTerminal(scan);
      assert.match(output, /0 findings reported/);
      assert.match(output, /does not mean your app is secure/);
      assert.match(output, /Not scanned:/);
      assert.match(output, /Suppressed: 0/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

function scanVirtualAll(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "nofreeride-cli-test-"));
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

describe("Pages Router warnings across hybrid and monorepo layouts", () => {
  it("emits Pages Router warning in terminal, markdown, and JSON even when handlers and findings exist", () => {
    const res = scanVirtualAll({
      "package.json": JSON.stringify({ dependencies: { next: "15.0.0", ai: "^4.0.0" } }),
      "pages/api/legacy-checkout.ts": `export default function handler() {}\n`,
      "app/api/chat/route.ts": `
        import { openai } from "@ai-sdk/openai";
        import { generateText } from "ai";
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
        }
      `,
    });

    assert.ok(res.coverage.handlersChecked > 0);
    assert.ok(res.findings.length > 0);
    assert.equal(res.warnings.length, 1);
    assert.match(res.warnings[0]!, /pages\/api\/\*\*/);

    assert.match(formatTerminal(res), /Warning:.*pages\/api\/\*\*/);
    assert.match(formatMarkdown(res), /> Warning:.*pages\/api\/\*\*/);

    const parsedJson = JSON.parse(formatJson(res)) as ScanResult;
    assert.equal(parsedJson.warnings.length, 1);
    assert.match(parsedJson.warnings[0]!, /pages\/api\/\*\*/);
  });

  it("emits Pages Router warning at a monorepo root where Next.js is not in root package.json", () => {
    const res = scanVirtualAll({
      "package.json": JSON.stringify({ private: true, workspaces: ["apps/*"] }),
      "apps/web/pages/api/webhook.ts": `export default function handler() {}\n`,
      "apps/web/app/api/health/route.ts": `export async function GET() { return Response.json({ ok: true }); }\n`,
    });

    assert.equal(res.stack.nextjs, false);
    assert.equal(res.coverage.handlersChecked, 1);
    assert.equal(res.findings.length, 0);
    assert.equal(res.warnings.length, 1);
    assert.match(res.warnings[0]!, /pages\/api\/\*\*/);
    assert.match(formatTerminal(res), /Warning:.*pages\/api\/\*\*/);
  });

  it("does not emit Next.js Pages Router warning for non-Next.js apps like Astro", () => {
    const res = scanVirtualAll({
      "package.json": JSON.stringify({ dependencies: { astro: "^4.0.0" } }),
      "src/pages/api/checkout.ts": `export async function POST() { return new Response("ok"); }\n`,
    });

    assert.equal(res.stack.nextjs, false);
    assert.equal(res.warnings.length, 0);
  });
});

describe("scanner directory traversal for build/dist/coverage", () => {
  it("scans build, dist, and coverage routes inside Next.js app/ and src/app/ while skipping android/app/build and package build folders", () => {
    const unauthAiRoute = `
      import { openai } from "@ai-sdk/openai";
      import { generateText } from "ai";
      export async function POST(req: Request) {
        const { prompt } = await req.json();
        return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
      }
    `;

    const res = scanVirtualAll({
      "package.json": JSON.stringify({ dependencies: { next: "15.0.0", ai: "^4.0.0" } }),
      "app/api/build/route.ts": unauthAiRoute,
      "src/app/api/dist/route.ts": unauthAiRoute,
      "src/app/coverage/route.ts": unauthAiRoute,
      "apps/web/package.json": JSON.stringify({ dependencies: { next: "15.0.0" } }),
      "apps/web/app/api/build/route.ts": unauthAiRoute,
      "android/app/build/generated/route.ts": unauthAiRoute,
      "ios/app/build/generated/route.ts": unauthAiRoute,
      "build/app/api/ignored/route.ts": unauthAiRoute,
      "dist/app/api/ignored/route.ts": unauthAiRoute,
      "packages/ui/dist/app/api/ignored/route.ts": unauthAiRoute,
    });

    assert.deepEqual(
      res.findings.map((f) => f.file).sort(),
      [
        "app/api/build/route.ts",
        "apps/web/app/api/build/route.ts",
        "src/app/api/dist/route.ts",
        "src/app/coverage/route.ts",
      ],
    );
  });

  it("skips app/dist and app/coverage when app/ is a separate package without root package.json, while still scanning app/app/api/build in Next.js", () => {
    const fakeStripeLive = "sk_live_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234";
    const unauthAiRoute = `
      import { openai } from "@ai-sdk/openai";
      import { generateText } from "ai";
      export async function POST(req: Request) {
        const { prompt } = await req.json();
        return Response.json(await generateText({ model: openai("gpt-4o-mini"), prompt }));
      }
    `;

    const nonNextRes = scanVirtualAll({
      "app/package.json": JSON.stringify({ dependencies: { react: "^19.0.0" } }),
      "app/dist/bundle.js": `"use client";\nexport const k = "${fakeStripeLive}";\n`,
      "app/coverage/report.js": `"use client";\nexport const k = "${fakeStripeLive}";\n`,
      "server/package.json": JSON.stringify({ dependencies: { express: "^4.0.0" } }),
      "server/index.ts": `export const ok = true;\n`,
    });
    assert.equal(nonNextRes.findings.length, 0);

    const nextWorkspaceRes = scanVirtualAll({
      "app/package.json": JSON.stringify({ dependencies: { next: "15.0.0", ai: "^4.0.0" } }),
      "app/app/api/build/route.ts": unauthAiRoute,
      "app/dist/bundle.js": `"use client";\nexport const k = "${fakeStripeLive}";\n`,
      "server/package.json": JSON.stringify({ dependencies: { express: "^4.0.0" } }),
    });
    assert.deepEqual(
      nextWorkspaceRes.findings.map((f) => f.file),
      ["app/app/api/build/route.ts"],
    );
  });
});

describe("reporter summary line and severity sorting", () => {
  const baseResult: ScanResult = {
    targetDir: "/tmp/demo",
    stack: {
      hasPackageJson: true,
      nextjs: true,
      nextBoundaryFile: null,
      stripe: true,
      supabase: false,
      vercelAiSdk: false,
      openai: false,
      anthropic: false,
      resend: false,
      providers: ["Stripe"],
    },
    findings: [],
    suppressed: [],
    warnings: [],
    routeInventory: [],
    coverage: {
      filesScanned: 4,
      handlersChecked: 4,
      rulesExecuted: 15,
      skippedFiles: [],
      parsedWithErrors: [],
      checked: [],
      notChecked: [],
    },
  };

  it("prints Found N issues summary and sorts critical -> high -> medium -> info in terminal and markdown", () => {
    const result: ScanResult = {
      ...baseResult,
      findings: [
        {
          ruleId: "rule/info",
          title: "Info issue",
          severity: "info",
          category: "billing-logic",
          file: "a.ts",
          line: 1,
          column: 1,
          risk: "r",
          fix: "f",
        },
        {
          ruleId: "rule/medium",
          title: "Medium issue",
          severity: "medium",
          category: "paid-api",
          file: "b.ts",
          line: 1,
          column: 1,
          risk: "r",
          fix: "f",
        },
        {
          ruleId: "rule/critical-1",
          title: "First critical issue",
          severity: "critical",
          category: "webhook",
          file: "c.ts",
          line: 1,
          column: 1,
          risk: "r",
          fix: "f",
        },
        {
          ruleId: "rule/high",
          title: "High issue",
          severity: "high",
          category: "fulfillment",
          file: "d.ts",
          line: 1,
          column: 1,
          risk: "r",
          fix: "f",
        },
        {
          ruleId: "rule/critical-2",
          title: "Second critical issue",
          severity: "critical",
          category: "keys",
          file: "e.ts",
          line: 1,
          column: 1,
          risk: "r",
          fix: "f",
        },
      ],
    };

    const term = formatTerminal(result);
    assert.match(term, /Found 5 issues: 2 critical, 1 high, 1 medium, 1 info/);
    const termOrder = [
      term.indexOf("First critical issue"),
      term.indexOf("Second critical issue"),
      term.indexOf("High issue"),
      term.indexOf("Medium issue"),
      term.indexOf("Info issue"),
    ];
    assert.ok(termOrder.every((idx, i) => idx >= 0 && (i === 0 || idx > termOrder[i - 1]!)));

    const md = formatMarkdown(result);
    assert.match(md, /Found 5 issues: 2 critical, 1 high, 1 medium, 1 info/);
    const mdOrder = [
      md.indexOf("## [CRITICAL] First critical issue"),
      md.indexOf("## [CRITICAL] Second critical issue"),
      md.indexOf("## [HIGH] High issue"),
      md.indexOf("## [MEDIUM] Medium issue"),
      md.indexOf("## [INFO] Info issue"),
    ];
    assert.ok(mdOrder.every((idx, i) => idx >= 0 && (i === 0 || idx > mdOrder[i - 1]!)));
  });

  it("uses singular issue label for a single finding", () => {
    const single: ScanResult = {
      ...baseResult,
      findings: [
        {
          ruleId: "rule/high",
          title: "Only high issue",
          severity: "high",
          category: "billing-logic",
          file: "a.ts",
          line: 1,
          column: 1,
          risk: "r",
          fix: "f",
        },
      ],
    };

    assert.match(formatTerminal(single), /Found 1 issue: 1 high/);
    assert.match(formatMarkdown(single), /Found 1 issue: 1 high/);
  });
});

describe("parse diagnostics reporting (parsedWithErrors)", () => {
  it("reports files with syntax errors or merge conflict markers while still running rules on recovered AST", () => {
    const res = scanVirtualAll({
      "app/api/broken/route.ts": `
        export async function POST(req: Request) {
          const x = ;
          return Response.json({ ok: true });
        }
      `,
      "components/Conflict.tsx": `
        "use client";
        const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;
        <<<<<<< HEAD
        export const label = "a";
        =======
        export const label = "b";
        >>>>>>> main
      `,
      "lib/clean.ts": `export const ok: number = 1;\n`,
    });

    assert.deepEqual(
      res.coverage.parsedWithErrors.map((f) => f.file).sort(),
      ["app/api/broken/route.ts", "components/Conflict.tsx"],
    );
    assert.ok(res.warnings.some((w) => /2 file\(s\) parsed with syntax errors/.test(w)));
    // Rules still run on recovered AST so the NEXT_PUBLIC_ secret is still caught.
    assert.ok(res.findings.some((f) => f.ruleId === "keys/secret-exposed-to-client"));

    const term = formatTerminal(res);
    assert.match(term, /Parsed with errors \(2 file\(s\)\):/);
    assert.match(term, /app\/api\/broken\/route\.ts/);
    assert.match(term, /components\/Conflict\.tsx/);

    const md = formatMarkdown(res);
    assert.match(md, /## Parsed with Errors/);
    assert.match(md, /components\/Conflict\.tsx/);

    const parsedJson = JSON.parse(formatJson(res)) as ScanResult;
    assert.equal(parsedJson.coverage.parsedWithErrors.length, 2);
  });

  it("reports 0 parsedWithErrors for valid TypeScript and JSX files", () => {
    const res = scanVirtualAll({
      "app/page.js": `export default function Page() { return <div className="x">Hi</div>; }\n`,
      "lib/ok.ts": `export const value: string = "ok";\n`,
    });
    assert.equal(res.coverage.parsedWithErrors.length, 0);
    assert.equal(res.warnings.length, 0);
  });
});
