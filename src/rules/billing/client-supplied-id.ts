import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalleeMethodName,
  getCalleeName,
  getStringLiteral,
  makeFinding,
  type ProjectIndex,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { isStripeWebhookRoute, looksLikeBillingWrite, statementAlwaysExits } from "../stripe/helpers.js";
import {
  type ClientInputs,
  collectClientInputs,
  findObjectPropertyAssignments,
  getClientFieldName,
  getHandlerFunctions,
  hasAdminAuthorization,
  unwrapExpr,
} from "./helpers.js";

const TARGET_USER_PROPS = new Set(["userId", "user_id", "p_user_id", "accountId", "account_id"]);
const TARGET_FILTER_COLUMNS = new Set(["id", "user_id", "userId", "account_id", "accountId"]);

// Whole-word billing tables only: never matches "plants" or "lesson_plans".
const BILLING_TABLE_WORD_RE =
  /\b(credits?|credit_?balance|balance|plans?|tiers?|subscriptions?|billing|quotas?|wallets?|entitlements?)\b/i;

function isStripeCustomerTargetedCall(call: ts.CallExpression): boolean {
  const name = getCalleeName(call);
  if (!name) return false;
  return (
    name.endsWith("billingPortal.sessions.create") ||
    name.endsWith("checkout.sessions.create") ||
    name.endsWith("customers.update") ||
    name.endsWith("customers.retrieve") ||
    name.endsWith("subscriptions.update") ||
    name.endsWith("subscriptions.cancel") ||
    name.endsWith("subscriptions.retrieve")
  );
}

function isStripeDirectIdArgCall(call: ts.CallExpression): boolean {
  const name = getCalleeName(call);
  if (!name) return false;
  return (
    name.endsWith("customers.update") ||
    name.endsWith("customers.retrieve") ||
    name.endsWith("subscriptions.update") ||
    name.endsWith("subscriptions.cancel") ||
    name.endsWith("subscriptions.retrieve")
  );
}

function chainContainsBillingWrite(call: ts.CallExpression): boolean {
  const text = call.getText();
  if (!/\.(update|insert|upsert|delete|set)\s*\(/.test(text)) return false;

  // Check table name in `.from("...")` or object fields using whole words.
  const fromMatch = text.match(/\.from\s*\(\s*["']([^"']+)["']\s*\)/);
  if (fromMatch?.[1]) {
    const table = fromMatch[1];
    // Explicitly exempt unrelated tables unless the payload modifies a billing column.
    if (BILLING_TABLE_WORD_RE.test(table)) return true;
    const writeMatch = text.match(/\.(update|insert|upsert|set)\s*\(([\s\S]*?)\)/);
    return Boolean(writeMatch?.[2] && BILLING_TABLE_WORD_RE.test(writeMatch[2]));
  }

  return BILLING_TABLE_WORD_RE.test(text);
}

function chainAlsoScopesToServerUser(call: ts.CallExpression, inputs: ClientInputs): boolean {
  // e.g. `supabase.from("...").update(...).eq("id", body.id).eq("user_id", user.id)`
  let root: ts.Node = call;
  while (
    root.parent &&
    ((ts.isPropertyAccessExpression(root.parent) && root.parent.expression === root) ||
      (ts.isCallExpression(root.parent) && root.parent.expression === root))
  ) {
    root = root.parent;
  }

  for (const chainedCall of findAll(root, ts.isCallExpression)) {
    if (getCalleeMethodName(chainedCall) !== "eq") continue;
    const colArg = chainedCall.arguments[0];
    // Supabase `.eq("user_id", x)` or Drizzle `eq(subs.userId, x)`.
    const col =
      getStringLiteral(colArg) ??
      (colArg && ts.isPropertyAccessExpression(colArg) ? colArg.name.text : null);
    const val = chainedCall.arguments[1];
    if (!col || !val) continue;
    if ((col === "user_id" || col === "userId" || col === "owner_id") && !getClientFieldName(val, inputs)) {
      return true;
    }
  }
  return false;
}

const OWNER_FIELD_RE = /^(user_?id|owner_?id|account_?id|customer(_?id)?|team_?id|org(anization)?_?id)$/i;

function isLiteralOrNullish(expr: ts.Expression): boolean {
  const u = unwrapExpr(expr);
  return (
    ts.isStringLiteral(u) ||
    ts.isNumericLiteral(u) ||
    u.kind === ts.SyntaxKind.NullKeyword ||
    u.kind === ts.SyntaxKind.TrueKeyword ||
    u.kind === ts.SyntaxKind.FalseKeyword ||
    (ts.isIdentifier(u) && u.text === "undefined")
  );
}

/**
 * Requires an actual comparison against a server-side value (e.g. `if (userId !== user.id) return 403`),
 * NOT type/null validation like `typeof customerId !== "string"` or `customerId == null`.
 * Also accepts a DB ownership lookup (`findFirst({ where: { stripeId, userId: user.id } })` + exit guard).
 */
function hasRealOwnershipGuard(
  fnBody: ts.Node,
  targetExpr: ts.Expression,
  inputs: ClientInputs,
): boolean {
  const targetText = targetExpr.getText().replace(/\s+/g, "");
  const isTargetInside = (node: ts.Node): boolean =>
    targetExpr.getStart() >= node.getStart() && targetExpr.getEnd() <= node.getEnd();

  // 1. Direct comparison in an exiting `if` or positive enclosing `if` against a non-literal, non-client server value.
  for (const ifStmt of findAll(fnBody, ts.isIfStatement)) {
    const exits = statementAlwaysExits(ifStmt.thenStatement);
    const guardsPositive = isTargetInside(ifStmt.thenStatement);
    if (!exits && !guardsPositive) continue;

    const comparisons = findAll(
      ifStmt.expression,
      (n): n is ts.BinaryExpression =>
        ts.isBinaryExpression(n) &&
        (n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
          n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken ||
          n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
          n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken),
    );

    for (const cmp of comparisons) {
      if (ts.isTypeOfExpression(cmp.left) || ts.isTypeOfExpression(cmp.right)) continue;
      const op = cmp.operatorToken.kind;
      const isEq =
        op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
      if (!exits && !isEq) continue;

      const leftNorm = cmp.left.getText().replace(/\s+/g, "");
      const rightNorm = cmp.right.getText().replace(/\s+/g, "");

      let otherSide: ts.Expression | null = null;
      if (leftNorm === targetText) otherSide = cmp.right;
      else if (rightNorm === targetText) otherSide = cmp.left;
      if (!otherSide) continue;

      if (isLiteralOrNullish(otherSide)) continue;
      if (getClientFieldName(otherSide, inputs)) continue;
      return true;
    }
  }

  // 2. Row/Stripe object looked up by the client ID, then compared against a server owner value.
  const usesTargetValue = (node: ts.Node): boolean =>
    findObjectPropertyAssignments(node).some((p) => p.value.getText().replace(/\s+/g, "") === targetText) ||
    findAll(node, ts.isCallExpression).some((c) => {
      const m = getCalleeMethodName(c);
      if (m === "eq") return c.arguments[1]?.getText().replace(/\s+/g, "") === targetText;
      if (m === "retrieve") return c.arguments[0]?.getText().replace(/\s+/g, "") === targetText;
      return false;
    });
  const rowVars = new Set<string>();
  for (const decl of findAll(fnBody, ts.isVariableDeclaration)) {
    if (!decl.initializer || !usesTargetValue(decl.initializer)) continue;
    for (const id of findAll(decl.name, ts.isIdentifier)) rowVars.add(id.text);
    if (ts.isIdentifier(decl.name)) rowVars.add(decl.name.text);
  }
  const isRowOwner = (e: ts.Expression): boolean => {
    const u = unwrapExpr(e);
    if (!ts.isPropertyAccessExpression(u) || !OWNER_FIELD_RE.test(u.name.text)) return false;
    let base: ts.Expression = u;
    while (ts.isPropertyAccessExpression(base)) base = unwrapExpr(base.expression);
    return ts.isIdentifier(base) && rowVars.has(base.text);
  };
  for (const ifStmt of findAll(fnBody, ts.isIfStatement)) {
    const exits = statementAlwaysExits(ifStmt.thenStatement);
    const guardsPositive = isTargetInside(ifStmt.thenStatement);
    if (!exits && !guardsPositive) continue;

    const ok = findAll(ifStmt.expression, ts.isBinaryExpression).some((cmp) => {
      const op = cmp.operatorToken.kind;
      const isNeq =
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsToken;
      const isEq =
        op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
      if (!((exits && isNeq) || (guardsPositive && isEq))) return false;
      const other = isRowOwner(cmp.left) ? cmp.right : isRowOwner(cmp.right) ? cmp.left : null;
      return other !== null && !isLiteralOrNullish(other) && !getClientFieldName(other, inputs);
    });
    if (ok) return true;
  }

  // 3. DB-level ownership lookup filtering by BOTH the client ID and a server-side userId.
  for (const call of findAll(fnBody, ts.isCallExpression)) {
    const method = getCalleeMethodName(call);
    if (
      method !== "findFirst" &&
      method !== "findUnique" &&
      method !== "findFirstOrThrow" &&
      method !== "findUniqueOrThrow" &&
      method !== "select" &&
      method !== "single" &&
      method !== "maybeSingle"
    ) {
      continue;
    }

    let chainRoot: ts.Node = call;
    while (
      chainRoot.parent &&
      ((ts.isPropertyAccessExpression(chainRoot.parent) && chainRoot.parent.expression === chainRoot) ||
        (ts.isCallExpression(chainRoot.parent) && chainRoot.parent.expression === chainRoot))
    ) {
      chainRoot = chainRoot.parent;
    }

    const usesTarget =
      findObjectPropertyAssignments(call).some(
        (p) => p.value.getText().replace(/\s+/g, "") === targetText,
      ) ||
      findAll(chainRoot, ts.isCallExpression).some(
        (c) =>
          getCalleeMethodName(c) === "eq" &&
          c.arguments[1]?.getText().replace(/\s+/g, "") === targetText,
      );
    if (!usesTarget) continue;

    // Look for a server-side `userId` / `user_id` filter in the same query object or chain.
    const props = findObjectPropertyAssignments(call);
    const hasServerUserProp = props.some(
      (p) =>
        (p.name === "userId" || p.name === "user_id" || p.name === "ownerId" || p.name === "owner_id") &&
        !getClientFieldName(p.value, inputs),
    );
    if (hasServerUserProp || chainAlsoScopesToServerUser(call, inputs)) {
      return true;
    }
  }

  return false;
}

export const clientSuppliedIdRule: RuleImplementation = {
  id: "billing/client-supplied-id",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];
    const seen = new Set<string>();

    for (const parsed of files) {
      if (isStripeWebhookRoute(parsed)) continue;

      for (const handler of getHandlerFunctions(parsed, idx)) {
        if (!handler.node.body) continue;

        const inputs = collectClientInputs(handler.node, handler.isServerAction);
        if (!inputs.reqParamName && inputs.rootObjects.size === 0 && inputs.varsByName.size === 0) continue;
        if (hasAdminAuthorization(handler, inputs)) continue;

        const targetFile = handler.ownerFile;
        const pushOnce = (node: ts.Node): void => {
          const f = makeFinding(this.id, targetFile, node);
          const key = `${f.file}:${f.line}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push(f);
          }
        };

        const calls = findAll(handler.node.body, ts.isCallExpression);
        for (const call of calls) {
          if (isStripeCustomerTargetedCall(call)) {
            if (isStripeDirectIdArgCall(call) && call.arguments[0]) {
              const clientField = getClientFieldName(call.arguments[0], inputs);
              if (clientField && !hasRealOwnershipGuard(handler.node.body, call.arguments[0], inputs)) {
                pushOnce(call.arguments[0]);
                continue;
              }
            }

            const props = findObjectPropertyAssignments(call);
            for (const prop of props) {
              if (prop.name !== "customer") continue;
              const clientField = getClientFieldName(prop.value, inputs);
              if (clientField && !hasRealOwnershipGuard(handler.node.body, prop.value, inputs)) {
                pushOnce(prop.node);
                break;
              }
            }
            continue;
          }

          const method = getCalleeMethodName(call);
          if (method === "eq" && chainContainsBillingWrite(call)) {
            if (chainAlsoScopesToServerUser(call, inputs)) continue;
            const col = getStringLiteral(call.arguments[0]);
            const valArg = call.arguments[1];
            if (col && TARGET_FILTER_COLUMNS.has(col) && valArg) {
              const clientField = getClientFieldName(valArg, inputs);
              if (clientField && !hasRealOwnershipGuard(handler.node.body, valArg, inputs)) {
                pushOnce(valArg);
                continue;
              }
            }
          }

          if (looksLikeBillingWrite(call)) {
            const props = findObjectPropertyAssignments(call);
            for (const prop of props) {
              if (!TARGET_USER_PROPS.has(prop.name)) continue;
              const clientField = getClientFieldName(prop.value, inputs);
              if (clientField && !hasRealOwnershipGuard(handler.node.body, prop.value, inputs)) {
                pushOnce(prop.node);
                break;
              }
            }
          }
        }
      }
    }

    return findings;
  },
};
