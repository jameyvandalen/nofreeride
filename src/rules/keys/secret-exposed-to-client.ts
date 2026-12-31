import ts from "typescript";
import { findAll, getStringLiteral, makeFinding } from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";

// Explicitly allow known browser-safe public keys.
const SAFE_NEXT_PUBLIC_KEY_RE =
  /^NEXT_PUBLIC_(STRIPE_PUBLISHABLE_KEY|SUPABASE_ANON_KEY|SUPABASE_PUBLISHABLE_KEY|POSTHOG_KEY|TURNSTILE_SITE_KEY|RECAPTCHA_SITE_KEY|CLERK_PUBLISHABLE_KEY|MAPS_API_KEY|GOOGLE_MAPS_API_KEY)$/;

const NEXT_PUBLIC_SECRET_RE =
  /^NEXT_PUBLIC_(?:OPENAI|ANTHROPIC|STRIPE_SECRET|STRIPE_WEBHOOK|RESEND|SUPABASE_SERVICE|SUPABASE_SECRET|GEMINI|DEEPSEEK|OPENROUTER|TWILIO)_[A-Z0-9_]*(?:KEY|SECRET|TOKEN)$|^NEXT_PUBLIC_[A-Z0-9_]*(?:SECRET_KEY|WEBHOOK_SECRET|SERVICE_ROLE_KEY|SERVICE_KEY|PRIVATE_KEY)$/;

// Match only full-length realistic keys. Do NOT match bare `re_` (Stripe refund IDs start with `re_`).
const FULL_LITERAL_KEY_PATTERNS: RegExp[] = [
  /^sk-proj-[A-Za-z0-9_-]{40,}$/,
  /^sk-svcacct-[A-Za-z0-9_-]{40,}$/,
  /^sk-ant-(?:api03-)?[A-Za-z0-9_-]{32,}$/,
  /^sk_live_[A-Za-z0-9]{24,}$/,
  /^rk_live_[A-Za-z0-9]{24,}$/,
  /^whsec_[A-Za-z0-9]{32,}$/,
  /^sb_secret_[A-Za-z0-9_-]{24,}$/,
  /^sk-[A-Za-z0-9]{48,}$/,
];

const RESEND_KEY_RE = /^re_[A-Za-z0-9_]{32,}$/;
const PLACEHOLDER_RE = /(your[_-]?key|placeholder|example|dummy|fake|test_key|xxxx|00000000)/i;
const RESEND_KEY_CONTEXT_RE = /(resend|api[_-]?key|authorization|bearer)/i;

const TEST_FILE_RE = /(?:^|\/)__tests__\/|\.(?:test|spec)\.[cm]?[jt]sx?$/;
const TEST_FILE_NOTE = "Found in a test file. Rotate it if it is a real key.";

function isSensitiveNextPublicEnv(name: string): boolean {
  if (SAFE_NEXT_PUBLIC_KEY_RE.test(name)) return false;
  return NEXT_PUBLIC_SECRET_RE.test(name);
}

function isFullLiteralSecret(value: string, contextText: string): boolean {
  if (PLACEHOLDER_RE.test(value)) return false;

  if (FULL_LITERAL_KEY_PATTERNS.some((re) => re.test(value))) {
    return true;
  }

  if (RESEND_KEY_RE.test(value) && RESEND_KEY_CONTEXT_RE.test(contextText)) {
    return true;
  }

  return false;
}

export const secretExposedToClientRule: RuleImplementation = {
  id: "keys/secret-exposed-to-client",
  run(files: ParsedSourceFile[]): Finding[] {
    const findings: Finding[] = [];

    for (const parsed of files) {
      const isTestFile = TEST_FILE_RE.test(parsed.file);
      const reportedLines = new Set<number>();
      const reportOnce = (node: ts.Node, note?: string, severity?: Finding["severity"]): void => {
        const finding = makeFinding(this.id, parsed, node, note, severity);
        if (!reportedLines.has(finding.line)) {
          reportedLines.add(finding.line);
          findings.push(finding);
        }
      };

      for (const prop of findAll(parsed.sourceFile, ts.isPropertyAccessExpression)) {
        if (prop.expression.getText() !== "process.env") continue;
        if (isSensitiveNextPublicEnv(prop.name.text)) {
          reportOnce(prop);
        }
      }

      for (const elem of findAll(parsed.sourceFile, ts.isElementAccessExpression)) {
        if (elem.expression.getText() !== "process.env") continue;
        const envName = getStringLiteral(elem.argumentExpression);
        if (envName && isSensitiveNextPublicEnv(envName)) {
          reportOnce(elem);
        }
      }

      const literals = findAll(
        parsed.sourceFile,
        (n): n is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral =>
          ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n),
      );

      for (const lit of literals) {
        const value = lit.text.trim().replace(/^Bearer\s+/i, "");
        if (value.length < 30) continue;
        const contextText = lit.parent ? lit.parent.getText() : "";
        if (isFullLiteralSecret(value, contextText)) {
          // Webhook tests need a `whsec_` value to sign fixtures so those are usually sample secrets
          if (isTestFile && value.startsWith("whsec_")) continue;
          if (isTestFile) reportOnce(lit, TEST_FILE_NOTE, "medium");
          else reportOnce(lit);
        }
      }
    }

    return findings;
  },
};
