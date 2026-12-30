#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { V1_RULES } from "../core/rules-meta.js";
import { scanProject } from "../core/runner.js";
import type { FailOnSeverity, OutputFormat, Severity } from "../core/types.js";
import { formatJson } from "../reporters/json.js";
import { formatMarkdown } from "../reporters/markdown.js";
import { formatTerminal } from "../reporters/terminal.js";
import { V1_RULE_IMPLEMENTATIONS } from "../rules/index.js";

function readPackageVersion(): string {
  try {
    const pkgUrl = new URL("../../package.json", import.meta.url);
    const pkg = JSON.parse(readFileSync(pkgUrl, "utf8")) as { version?: string };
    return pkg.version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
}

const VERSION = readPackageVersion();

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 3,
  high: 2,
  medium: 1,
  info: 0,
};

function printHelp(): void {
  console.log(`nofreeride v${VERSION} - Finds the bugs that let users get your paid plans or API credits for free.

Scans Next.js (App Router), Stripe, Supabase, and AI SDK code locally for billing, fulfillment, webhook, credit, and exposed-key bugs.
Runs 100% locally with no telemetry, no network calls, and no API key required.

Usage:
  npx nofreeride [dir] [options]
  npx nofreeride rules

Commands:
  rules                 List all v1 rules in plain English

Options:
  --format <fmt>        Output format: terminal (default), md, json
  --fail-on <level>     Exit 1 threshold: critical, high (default), medium, none
  -h, --help            Show this help message
  -v, --version         Show version number

Note: Static checks cannot inspect RLS policies, WAF/CDN rate limits, or provider dashboard settings. "0 findings" does not mean your app is secure.`);
}

function printRules(): void {
  console.log(`nofreeride v1 rules (${V1_RULES.length} defined, ${V1_RULE_IMPLEMENTATIONS.length} active)\n`);
  for (const rule of V1_RULES) {
    const status = V1_RULE_IMPLEMENTATIONS.some((r) => r.id === rule.id) ? "active" : "planned";
    console.log(`[${rule.severity.toUpperCase()}] ${rule.title}`);
    console.log(`  Rule: ${rule.id} (${rule.group}, ${status})`);
  }
}

function shouldFail(findings: { severity: Severity }[], failOn: FailOnSeverity): boolean {
  if (failOn === "none") return false;
  const threshold = SEVERITY_RANK[failOn];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}

function main(): void {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        format: { type: "string", default: "terminal" },
        "fail-on": { type: "string", default: "high" },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "v", default: false },
      },
    });
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  if (parsed.values.help) {
    printHelp();
    process.exit(0);
  }

  if (parsed.values.version) {
    console.log(VERSION);
    process.exit(0);
  }

  const firstPositional = parsed.positionals[0];
  if (firstPositional === "rules") {
    printRules();
    process.exit(0);
  }

  if (parsed.positionals.length > 1) {
    console.error("Error: expected at most one target directory. Run nofreeride once per directory.");
    process.exit(2);
  }

  const format = parsed.values.format as OutputFormat;
  if (format !== "terminal" && format !== "md" && format !== "json") {
    console.error(`Error: invalid --format "${String(format)}". Use terminal, md, or json.`);
    process.exit(2);
  }

  const failOn = parsed.values["fail-on"] as FailOnSeverity;
  if (failOn !== "critical" && failOn !== "high" && failOn !== "medium" && failOn !== "none") {
    console.error(`Error: invalid --fail-on "${String(failOn)}". Use critical, high, medium, or none.`);
    process.exit(2);
  }

  const targetDir = resolve(firstPositional ?? process.cwd());

  try {
    const result = scanProject(targetDir, V1_RULE_IMPLEMENTATIONS);
    if (result.coverage.filesScanned === 0) {
      console.error(`Error: no JS/TS files found in ${targetDir}`);
      process.exit(2);
    }

    if (format === "json") console.log(formatJson(result));
    else if (format === "md") console.log(formatMarkdown(result));
    else console.log(formatTerminal(result));

    process.exit(shouldFail(result.findings, failOn) ? 1 : 0);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

main();
