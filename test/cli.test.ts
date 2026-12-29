import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { V1_RULES } from "../src/core/rules-meta.js";
import { scanProject } from "../src/core/runner.js";
import { applySuppressions, parseSuppressions } from "../src/core/suppressions.js";
import type { Finding } from "../src/core/types.js";
import { detectStack } from "../src/detector/index.js";
import { formatTerminal } from "../src/reporters/terminal.js";

describe("rule metadata", () => {
  it("defines 14 unique v1 rules", () => {
    assert.equal(V1_RULES.length, 14);
    const ids = new Set(V1_RULES.map((r) => r.id));
    assert.equal(ids.size, 14);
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
