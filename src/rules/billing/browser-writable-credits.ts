import ts from "typescript";
import {
  findAll,
  getCalleeMethodName,
  getStringLiteral,
  hasDirective,
  makeFinding,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { findObjectPropertyAssignments } from "./helpers.js";

const ALWAYS_SENSITIVE_FIELDS = new Set([
  "credits",
  "credit_balance",
  "creditBalance",
  "credits_remaining",
  "creditsRemaining",
  "remaining_credits",
  "plan",
  "tier",
  "subscription_status",
  "subscriptionStatus",
  "is_pro",
  "isPro",
  "quota",
]);

// For generic "balance", exclude obvious non-SaaS finance/budget tables like `bank_accounts`.
const NON_SAAS_BALANCE_TABLES_RE =
  /\b(bank_?accounts?|expenses?|budgets?|transactions?|ledgers?|categories|invoices?|savings)\b/i;

const CLIENT_CREDIT_RPC_RE =
  /(add|grant|increment|set|topup|upgrade|update)_?(user_?)?(credits?|balance|plan|tier|pro)/i;

function isClientDbMutationCall(call: ts.CallExpression): boolean {
  const method = getCalleeMethodName(call);
  if (!method) return false;

  if (method === "updateDoc" || method === "setDoc") {
    return true;
  }

  if (method === "update" || method === "upsert" || method === "insert") {
    const exprText = call.expression.getText();
    return exprText.includes(".from(") || exprText.includes("supabase");
  }

  return false;
}

function isClientCreditRpcCall(call: ts.CallExpression): boolean {
  if (getCalleeMethodName(call) !== "rpc") return false;
  const fnName = getStringLiteral(call.arguments[0]);
  return Boolean(fnName && CLIENT_CREDIT_RPC_RE.test(fnName));
}

export const browserWritableCreditsRule: RuleImplementation = {
  id: "billing/browser-writable-credits",
  run(files: ParsedSourceFile[]): Finding[] {
    const findings: Finding[] = [];

    for (const parsed of files) {
      if (!hasDirective(parsed.sourceFile, "use client")) continue;

      const calls = findAll(parsed.sourceFile, ts.isCallExpression);
      for (const call of calls) {
        if (isClientCreditRpcCall(call)) {
          findings.push(makeFinding(this.id, parsed, call));
          continue;
        }

        if (!isClientDbMutationCall(call)) continue;

        const props = findObjectPropertyAssignments(call);
        const alwaysSensitive = props.find((p) => ALWAYS_SENSITIVE_FIELDS.has(p.name));
        if (alwaysSensitive) {
          findings.push(makeFinding(this.id, parsed, call));
          continue;
        }

        const hasBalance = props.some((p) => p.name === "balance");
        if (hasBalance && !NON_SAAS_BALANCE_TABLES_RE.test(call.getText())) {
          findings.push(makeFinding(this.id, parsed, call));
        }
      }
    }

    return findings;
  },
};
