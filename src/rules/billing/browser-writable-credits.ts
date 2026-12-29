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

const PREMIUM_FIELDS = new Set(["is_premium", "isPremium"]);

// Match user/profile/account style words at the end of the table or collection name so `user_profiles` matches and `user_posts` does not.
const USER_ACCOUNT_TABLE_SUFFIX_RE =
  /(?:^|[^a-z])(users?|profiles?|accounts?|members?|memberships?|customers?|subscriptions?|entitlements?|billing|workspaces?|teams?|orgs?|organizations?|tenants?)$/i;

const CLIENT_CREDIT_RPC_RE =
  /(add|grant|increment|set|topup|upgrade|update)_?(user_?)?(credits?|balance|plan|tier|pro|premium(?:$|_?(?:access|status|plan|tier|membership|subscription|account|user)$))/i;

function isUserAccountTableName(name: string, isIdentifier = false): boolean {
  const cleaned = isIdentifier ? name.replace(/(?:DocRef|Ref|Doc)$/, "") : name;
  const normalized = cleaned.replace(/([a-z])([A-Z])/g, "$1_$2");
  return USER_ACCOUNT_TABLE_SUFFIX_RE.test(normalized);
}

function extractFirestorePathSegments(args: readonly ts.Expression[]): (string | null)[] {
  const segments: (string | null)[] = [];
  for (const arg of args) {
    const lit = getStringLiteral(arg);
    if (lit !== null) {
      for (const part of lit.split("/")) {
        if (part.length > 0) segments.push(part);
      }
      continue;
    }
    if (ts.isTemplateExpression(arg)) {
      const pieces: (string | null)[] = [];
      const pushStatic = (text: string): void => {
        const split = text.split("/");
        for (let i = 0; i < split.length; i++) {
          if (i > 0) pieces.push("/");
          const part = split[i]!;
          if (part.length > 0) pieces.push(part);
        }
      };
      pushStatic(arg.head.text);
      for (const span of arg.templateSpans) {
        pieces.push(null);
        pushStatic(span.literal.text);
      }

      let curStatic = "";
      let curDynamic = false;
      const flush = (): void => {
        if (curDynamic) segments.push(null);
        else if (curStatic.length > 0) segments.push(curStatic);
        curStatic = "";
        curDynamic = false;
      };
      for (const piece of pieces) {
        if (piece === "/") flush();
        else if (piece === null) curDynamic = true;
        else curStatic += piece;
      }
      flush();
      continue;
    }
    segments.push(null);
  }
  return segments;
}

function getFirestoreLastCollection(refArg: ts.Expression): { name: string; isIdentifier: boolean } | null {
  if (ts.isIdentifier(refArg)) {
    return { name: refArg.text, isIdentifier: true };
  }
  if (!ts.isCallExpression(refArg)) return null;

  const refMethod = getCalleeMethodName(refArg);
  if (refMethod !== "doc" && refMethod !== "collection") return null;

  // Unwrap `doc(collection(db, "users", uid, "posts"), id)` into a single flat path.
  const firstArg = refArg.arguments[0];
  let segments: (string | null)[];
  if (
    firstArg &&
    ts.isCallExpression(firstArg) &&
    (getCalleeMethodName(firstArg) === "collection" || getCalleeMethodName(firstArg) === "doc")
  ) {
    segments = [
      ...extractFirestorePathSegments(firstArg.arguments.slice(1)),
      ...extractFirestorePathSegments(refArg.arguments.slice(1)),
    ];
  } else {
    segments = extractFirestorePathSegments(refArg.arguments.slice(1));
  }

  if (segments.length === 0) return null;
  // Firestore paths alternate collection (even index) and document ID (odd index).
  const lastCollectionIndex = segments.length % 2 === 0 ? segments.length - 2 : segments.length - 1;
  const lastCollection = segments[lastCollectionIndex];
  return lastCollection ? { name: lastCollection, isIdentifier: false } : null;
}

function getClientMutationTargetTable(call: ts.CallExpression): { name: string; isIdentifier: boolean } | null {
  const method = getCalleeMethodName(call);
  if (method === "update" || method === "upsert" || method === "insert") {
    const fromCall = findAll(call.expression, ts.isCallExpression).find(
      (c) => getCalleeMethodName(c) === "from",
    );
    const tableArg = fromCall?.arguments[0];
    if (!tableArg) return null;
    const lit = getStringLiteral(tableArg);
    if (lit !== null) return { name: lit, isIdentifier: false };
    if (ts.isIdentifier(tableArg)) return { name: tableArg.text, isIdentifier: true };
    return null;
  }

  if (method === "updateDoc" || method === "setDoc") {
    const refArg = call.arguments[0];
    return refArg ? getFirestoreLastCollection(refArg) : null;
  }

  return null;
}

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
          continue;
        }

        const hasPremium = props.some((p) => PREMIUM_FIELDS.has(p.name));
        if (hasPremium) {
          const tableTarget = getClientMutationTargetTable(call);
          if (tableTarget && isUserAccountTableName(tableTarget.name, tableTarget.isIdentifier)) {
            findings.push(makeFinding(this.id, parsed, call));
          }
        }
      }
    }

    return findings;
  },
};
