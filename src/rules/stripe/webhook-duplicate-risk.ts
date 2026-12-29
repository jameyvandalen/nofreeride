import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalleeMethodName,
  getCalleeName,
  getCalledUnits,
  getStringLiteral,
  makeFinding,
  type ProjectIndex,
  stripComments,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { isStripeSdkCall, isStripeWebhookRoute, looksLikeBillingWrite } from "./helpers.js";

const DEDUP_EVENT_TABLE_RE =
  /(webhook_?events?|stripe_?events?|processed_?events?|idempotenc)/i;
const INCREMENT_RPC_RE = /(add|inc|increment|grant|topup|credit)/i;
const CREDIT_GRANT_FN_RE = /^(add|increment|grant|topup)Credits?$/i;
const LOGGER_CALL_RE = /^(console|logger|log)\./i;

function isLoggingCall(call: ts.CallExpression): boolean {
  const name = getCalleeName(call);
  return Boolean(name && LOGGER_CALL_RE.test(name));
}

function hasRealEventIdDeduplication(node: ts.Node): boolean {
  const code = stripComments(node.getText());

  if (
    /\b23505\b/.test(code) ||
    /\bP2002\b/.test(code) ||
    /\bonConflict(?:DoNothing|DoUpdate)?\b/.test(code)
  ) {
    return true;
  }

  for (const call of findAll(node, ts.isCallExpression)) {
    if (isLoggingCall(call)) continue;
    const method = getCalleeMethodName(call);
    if (!method) continue;

    const callText = stripComments(call.getText());
    const isStoreOrLookup =
      method === "insert" ||
      method === "upsert" ||
      method === "create" ||
      method === "findUnique" ||
      method === "findFirst" ||
      method === "eq" ||
      method === "get" ||
      method === "set" ||
      method === "setnx" ||
      method === "setNX" ||
      method === "exists" ||
      method === "has" ||
      method === "add" ||
      method === "rpc" ||
      method === "query" ||
      method === "execute";

    if (!isStoreOrLookup) continue;

    if (
      /\bevent\.id\b/.test(callText) ||
      /\b(stripe_?event_?id|eventId|stripeEventId)\b/i.test(callText) ||
      DEDUP_EVENT_TABLE_RE.test(callText) ||
      /\b(checkout_?session_?id|checkoutSessionId|stripe_?session_?id|stripeSessionId|payment_?intent_?id|paymentIntentId)\b/i.test(
        callText,
      )
    ) {
      return true;
    }
  }

  return false;
}

function hasIncrementPattern(text: string): boolean {
  const hasIncrementObj = /\bincrement\s*:/.test(text);
  const hasBalanceAdd = /(credits|balance|tokens_remaining|credits_remaining|quota)\s*[:=][^,}\n]*\+/.test(
    text,
  );
  return hasIncrementObj || hasBalanceAdd;
}

function isRiskyIncrementOrUnkeyedInsert(call: ts.CallExpression): boolean {
  if (isStripeSdkCall(call)) return false;

  const method = getCalleeMethodName(call);
  if (!method) return false;

  const text = call.getText();

  // Upserts are idempotent ONLY if they don't add to a balance (`upsert({ credits: p.credits + 100 })`).
  if (method === "upsert") {
    return hasIncrementPattern(text);
  }

  if (CREDIT_GRANT_FN_RE.test(method)) return true;

  if (method === "rpc") {
    const fnName = getStringLiteral(call.arguments[0]);
    return Boolean(fnName && INCREMENT_RPC_RE.test(fnName));
  }

  if (method === "update" || method === "set" || method === "query" || method === "execute") {
    return hasIncrementPattern(text);
  }

  if (method === "insert" || method === "create") {
    if (DEDUP_EVENT_TABLE_RE.test(text)) return false;
    return looksLikeBillingWrite(call);
  }

  return false;
}

export const webhookDuplicateRiskRule: RuleImplementation = {
  id: "stripe/webhook-duplicate-risk",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];

    for (const parsed of files) {
      if (!isStripeWebhookRoute(parsed)) continue;

      const helperUnits = getCalledUnits(parsed.sourceFile, parsed, idx);
      const unitNodes = [{ file: parsed, node: parsed.sourceFile }, ...helperUnits];

      if (unitNodes.some((u) => hasRealEventIdDeduplication(u.node))) continue;

      for (const unit of unitNodes) {
        const riskyCall = findAll(unit.node, ts.isCallExpression).find(
          isRiskyIncrementOrUnkeyedInsert,
        );
        if (riskyCall) {
          findings.push(makeFinding(this.id, unit.file, riskyCall));
          break;
        }
      }
    }

    return findings;
  },
};
