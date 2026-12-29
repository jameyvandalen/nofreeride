import ts from "typescript";
import {
  findAll,
  getCalleeMethodName,
  getCalleeName,
  isAppRouterRouteFile,
} from "../../core/ast.js";
import type { ParsedSourceFile } from "../../core/runner.js";

const STRIPE_WEBHOOK_EVENTS = new Set([
  "checkout.session.completed",
  "checkout.session.async_payment_succeeded",
  "checkout.session.async_payment_failed",
  "checkout.session.expired",
  "invoice.paid",
  "invoice.payment_succeeded",
  "invoice.payment_failed",
  "customer.subscription.created",
  "customer.subscription.updated",
  "customer.subscription.deleted",
  "payment_intent.succeeded",
  "payment_intent.payment_failed",
  "charge.succeeded",
  "charge.refunded",
]);

export function isStripeSdkCall(call: ts.CallExpression): boolean {
  const name = getCalleeName(call);
  if (!name) return false;
  return (
    /^stripe[A-Za-z0-9_]*\./i.test(name) ||
    name.includes("checkout.sessions.") ||
    name.includes("billingPortal.sessions.") ||
    name.includes("paymentIntents.") ||
    name.includes("webhooks.constructEvent")
  );
}

const EQUALITY_OPS = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
]);

function hasPostRouteExport(sourceFile: ts.SourceFile): boolean {
  if (findPostHandler(sourceFile) !== null) return true;
  for (const stmt of sourceFile.statements) {
    if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      if (stmt.exportClause.elements.some((el) => el.name.text === "POST")) {
        return true;
      }
    }
  }
  return false;
}

function isStripeWebhookEventLiteral(
  node: ts.Node,
): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return (
    (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
    STRIPE_WEBHOOK_EVENTS.has(node.text)
  );
}

function looksLikeHandlerValue(expr: ts.Expression): boolean {
  if (
    ts.isStringLiteral(expr) ||
    ts.isNoSubstitutionTemplateLiteral(expr) ||
    ts.isTemplateExpression(expr) ||
    ts.isNumericLiteral(expr) ||
    expr.kind === ts.SyntaxKind.TrueKeyword ||
    expr.kind === ts.SyntaxKind.FalseKeyword ||
    expr.kind === ts.SyntaxKind.NullKeyword ||
    ts.isObjectLiteralExpression(expr) ||
    ts.isArrayLiteralExpression(expr)
  ) {
    return false;
  }
  return true;
}

function isInsideWebhookSetupOrLabel(lit: ts.StringLiteral): boolean {
  if (
    ts.isPropertyAssignment(lit.parent) &&
    lit.parent.name === lit &&
    !looksLikeHandlerValue(lit.parent.initializer)
  ) {
    return true;
  }

  let current: ts.Node | undefined = lit.parent;
  while (current) {
    if (
      ts.isPropertyAssignment(current) &&
      ts.isIdentifier(current.name) &&
      current.name.text === "enabled_events"
    ) {
      return true;
    }
    if (ts.isCallExpression(current)) {
      const name = getCalleeName(current);
      if (name && name.includes("webhookEndpoints.")) {
        return true;
      }
    }
    current = current.parent;
  }

  return false;
}

// Match actual event dispatch rather than label maps, comments or webhook endpoint setup lists
function branchesOnStripeWebhookEvent(sourceFile: ts.SourceFile): boolean {
  const eventStringVars = new Set<string>();
  const eventCollectionVars = new Set<string>();
  for (const decl of findAll(sourceFile, ts.isVariableDeclaration)) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    if (isStripeWebhookEventLiteral(decl.initializer)) {
      eventStringVars.add(decl.name.text);
    } else if (findAll(decl.initializer, isStripeWebhookEventLiteral).length > 0) {
      eventCollectionVars.add(decl.name.text);
    }
  }

  const isEventRef = (node: ts.Node): boolean =>
    isStripeWebhookEventLiteral(node) || (ts.isIdentifier(node) && eventStringVars.has(node.text));

  for (const clause of findAll(sourceFile, ts.isCaseClause)) {
    if (isEventRef(clause.expression)) return true;
  }

  for (const bin of findAll(sourceFile, ts.isBinaryExpression)) {
    if (!EQUALITY_OPS.has(bin.operatorToken.kind)) continue;
    if (isEventRef(bin.left) || isEventRef(bin.right)) {
      return true;
    }
  }

  for (const prop of findAll(sourceFile, ts.isPropertyAssignment)) {
    if (
      ts.isStringLiteral(prop.name) &&
      STRIPE_WEBHOOK_EVENTS.has(prop.name.text) &&
      looksLikeHandlerValue(prop.initializer)
    ) {
      return true;
    }
  }

  for (const call of findAll(sourceFile, ts.isCallExpression)) {
    const method = getCalleeMethodName(call);
    if (method !== "includes" && method !== "has") continue;
    if (call.arguments.some(isEventRef)) return true;
    if (ts.isPropertyAccessExpression(call.expression)) {
      const receiver = call.expression.expression;
      if (
        (ts.isIdentifier(receiver) && eventCollectionVars.has(receiver.text)) ||
        findAll(receiver, isStripeWebhookEventLiteral).length > 0
      ) {
        return true;
      }
    }
  }

  return false;
}

export function isStripeWebhookRoute(parsed: ParsedSourceFile): boolean {
  if (!isAppRouterRouteFile(parsed.file)) return false;

  const lowerPath = parsed.file.toLowerCase();
  const hasHookPath =
    lowerPath.includes("webhook") || /(?:^|[^a-z])hooks?(?:$|[^a-z])/.test(lowerPath);
  if (lowerPath.includes("stripe") && hasHookPath) {
    return true;
  }

  const mentionsStripe =
    parsed.text.includes("stripe-signature") ||
    parsed.text.includes("STRIPE_WEBHOOK_SECRET") ||
    parsed.text.includes("constructEvent") ||
    /from\s+["']stripe["']/.test(parsed.text);

  if (mentionsStripe) {
    const strings = findAll(parsed.sourceFile, ts.isStringLiteral);
    if (
      strings.some(
        (lit) => STRIPE_WEBHOOK_EVENTS.has(lit.text) && !isInsideWebhookSetupOrLabel(lit),
      )
    ) {
      return true;
    }
  }

  return hasPostRouteExport(parsed.sourceFile) && branchesOnStripeWebhookEvent(parsed.sourceFile);
}

export function findConstructEventCalls(root: ts.Node): ts.CallExpression[] {
  return findAll(root, ts.isCallExpression).filter((call) => {
    const method = getCalleeMethodName(call);
    return method === "constructEvent" || method === "constructEventAsync";
  });
}

export function statementAlwaysExits(stmt: ts.Statement): boolean {
  if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true;
  if (ts.isExpressionStatement(stmt)) {
    const e = ts.isAwaitExpression(stmt.expression) ? stmt.expression.expression : stmt.expression;
    return (
      ts.isCallExpression(e) &&
      ts.isIdentifier(e.expression) &&
      /^(redirect|permanentRedirect|notFound|forbidden|unauthorized)$/.test(e.expression.text)
    );
  }
  if (ts.isBlock(stmt)) {
    return stmt.statements.some((s) => statementAlwaysExits(s));
  }
  if (ts.isIfStatement(stmt)) {
    if (!stmt.elseStatement) return false;
    return statementAlwaysExits(stmt.thenStatement) && statementAlwaysExits(stmt.elseStatement);
  }
  return false;
}

function isBypassedByOptionalSignatureIf(call: ts.CallExpression): boolean {
  const sigArg = call.arguments[1];
  const sigText = sigArg ? sigArg.getText().replace(/\s+/g, "") : "";

  let current: ts.Node | undefined = call.parent;
  while (current) {
    if (ts.isIfStatement(current)) {
      const inThen =
        call.getStart() >= current.thenStatement.getStart() &&
        call.getEnd() <= current.thenStatement.getEnd();
      if (inThen) {
        const cond = current.expression.getText().replace(/\s+/g, "");
        const checksSig =
          (sigText.length > 0 && cond.includes(sigText)) ||
          /\b(sig|signature)\b/i.test(current.expression.getText());
        if (checksSig) {
          const elseExits = current.elseStatement
            ? statementAlwaysExits(current.elseStatement)
            : false;
          if (!elseExits) return true;
        }
      }
    }
    current = current.parent;
  }
  return false;
}

/**
 * Checks whether a `constructEvent` call actually rejects invalid or missing signatures.
 * Returns false for bypass patterns like `try { constructEvent(...) } catch { event = JSON.parse(raw) }`
 * or `if (sig) { constructEvent(...) } else { event = JSON.parse(raw) }`.
 */
export function hasEffectiveConstructEvent(root: ts.Node): boolean {
  const calls = findConstructEventCalls(root);
  if (calls.length === 0) return false;

  for (const call of calls) {
    if (isBypassedByOptionalSignatureIf(call)) continue;

    let enclosingTry: ts.TryStatement | null = null;
    let current: ts.Node | undefined = call.parent;
    while (current) {
      if (ts.isTryStatement(current)) {
        const inTryBlock =
          call.getStart() >= current.tryBlock.getStart() &&
          call.getEnd() <= current.tryBlock.getEnd();
        if (inTryBlock) {
          enclosingTry = current;
          break;
        }
      }
      current = current.parent;
    }

    if (!enclosingTry || !enclosingTry.catchClause) {
      return true;
    }

    const catchBlock = enclosingTry.catchClause.block;
    const catchText = catchBlock.getText();
    const fallsBackToJsonParse = /\bJSON\.parse\s*\(/.test(catchText);
    if (!fallsBackToJsonParse && statementAlwaysExits(catchBlock)) {
      return true;
    }
  }

  return false;
}

export function findPostHandler(sourceFile: ts.SourceFile): ts.Node | null {
  for (const stmt of sourceFile.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === "POST") {
      return stmt;
    }
    if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.name.text === "POST") {
          return decl;
        }
      }
    }
  }
  return null;
}

export function isRequestJsonCall(call: ts.CallExpression, reqParamName?: string | null): boolean {
  if (!ts.isPropertyAccessExpression(call.expression)) return false;
  if (call.expression.name.text !== "json") return false;
  const receiver = call.expression.expression.getText();
  if (reqParamName && receiver === reqParamName) return true;
  return /^(req|request)$/i.test(receiver);
}

export function isJsonStringifyCall(node: ts.Expression): boolean {
  return ts.isCallExpression(node) && getCalleeName(node) === "JSON.stringify";
}

export function hasStripeSessionRetrieve(root: ts.Node): boolean {
  return findAll(root, ts.isCallExpression).some((call) => {
    const name = getCalleeName(call);
    if (!name) return false;
    return (
      name.endsWith("checkout.sessions.retrieve") ||
      name.endsWith("paymentIntents.retrieve") ||
      name.endsWith("subscriptions.retrieve")
    );
  });
}

const PAYMENT_STATUS_RE = /\b(payment_status|paymentStatus)\b/;

function leavesSwitchBefore(ifStmt: ts.IfStatement, writeNode?: ts.Node): boolean {
  const t = ifStmt.thenStatement;
  const last = ts.isBlock(t) ? t.statements[t.statements.length - 1] : t;
  if (!last || !ts.isBreakStatement(last)) return false;
  let c: ts.Node | undefined = ifStmt.parent;
  while (c && !ts.isCaseClause(c)) {
    if (ts.isIterationStatement(c, false) || ts.isFunctionLike(c)) return false;
    c = c.parent;
  }
  return Boolean(
    c && (!writeNode || (writeNode.getStart() >= c.getStart() && writeNode.getEnd() <= c.getEnd())),
  );
}

function collectPaymentStatusVars(scope: ts.Node): Set<string> {
  const vars = new Set<string>();
  for (const decl of findAll(scope, ts.isVariableDeclaration)) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    if (!(ts.getCombinedNodeFlags(decl) & ts.NodeFlags.Const)) continue;
    if (PAYMENT_STATUS_RE.test(decl.initializer.getText())) {
      vars.add(decl.name.text);
    }
  }
  return vars;
}

function exprChecksPaymentStatus(expr: ts.Expression, statusVars: Set<string>): boolean {
  if (PAYMENT_STATUS_RE.test(expr.getText())) return true;
  if (statusVars.size === 0) return false;
  return findAll(expr, ts.isIdentifier).some((id) => {
    if (!statusVars.has(id.text)) return false;
    if (ts.isPropertyAccessExpression(id.parent) && id.parent.name === id) return false;
    if (ts.isPropertyAssignment(id.parent) && id.parent.name === id) return false;
    return true;
  });
}

/**
 * Requires `payment_status` to actually gate fulfillment:
 * - Either an early-exit `if (payment_status !== "paid") return/throw/break;` before the write, OR
 * - An enclosing `if (payment_status === "paid") { ... write ... }` / `switch (payment_status)` around the write.
 * Also follows `const` variables derived from `payment_status` (e.g. `const isPaid = session.payment_status === "paid"`).
 * Logging `console.log(payment_status)` or rendering `{payment_status === "paid" ? "Paid" : "Pending"}`
 * in JSX does NOT count as gating fulfillment.
 */
export function checksPaymentStatusGating(
  root: ts.Node,
  writeNode?: ts.Node,
  extraDeclScope?: ts.Node,
): boolean {
  const statusVars = collectPaymentStatusVars(root);
  if (extraDeclScope && extraDeclScope !== root) {
    for (const v of collectPaymentStatusVars(extraDeclScope)) {
      statusVars.add(v);
    }
  }

  for (const ifStmt of findAll(root, ts.isIfStatement)) {
    if (!exprChecksPaymentStatus(ifStmt.expression, statusVars)) continue;

    // Pattern 1: early-exit guard (`if (session.payment_status !== "paid") return/break;`) before write.
    if (statementAlwaysExits(ifStmt.thenStatement) || leavesSwitchBefore(ifStmt, writeNode)) {
      if (!writeNode || ifStmt.getEnd() <= writeNode.getStart()) {
        return true;
      }
    }

    // Pattern 2: enclosing `if (session.payment_status === "paid") { fulfill... }`.
    if (writeNode) {
      const inThen =
        writeNode.getStart() >= ifStmt.thenStatement.getStart() &&
        writeNode.getEnd() <= ifStmt.thenStatement.getEnd();
      const inElse =
        ifStmt.elseStatement !== undefined &&
        writeNode.getStart() >= ifStmt.elseStatement.getStart() &&
        writeNode.getEnd() <= ifStmt.elseStatement.getEnd();
      if (inThen || inElse) return true;
    } else {
      // No specific write node provided (e.g. checking a fulfill helper): verify the `if` body
      // performs a real write/call rather than only logging.
      const callsInBranch = findAll(ifStmt.thenStatement, ts.isCallExpression);
      const nonLogCall = callsInBranch.some((c) => !/^(console|logger|log)\./i.test(getCalleeName(c) ?? ""));
      if (nonLogCall) return true;
    }
  }

  for (const sw of findAll(root, ts.isSwitchStatement)) {
    if (!exprChecksPaymentStatus(sw.expression, statusVars)) continue;
    if (!writeNode || (writeNode.getStart() >= sw.getStart() && writeNode.getEnd() <= sw.getEnd())) {
      return true;
    }
  }

  return false;
}

// Whole-word billing/entitlement identifiers: "plan" never matches "plants" or "lesson_plans",
// "pro" never matches "provider"/"product"/"process", while snake_case RPCs like `add_credits` match cleanly.
const BILLING_WORD_RE =
  /(?:^|[^a-z])(credits?|credit_?balance|creditBalance|credits_?remaining|creditsRemaining|balance|tiers?|subscriptions?|user_?subscriptions?|userSubscription|orders?|entitlements?|licenses?|purchases?|quotas?|wallets?|topups?|is_?pro|isPro|is_?premium|isPremium|pro_?plan|subscription_?status|subscriptionStatus)(?:$|[^a-z])|\bplans?\b/i;

export function looksLikeBillingWrite(call: ts.CallExpression): boolean {
  if (isStripeSdkCall(call)) return false;

  const method = getCalleeMethodName(call);
  if (!method) return false;

  const isDbMutation =
    method === "insert" ||
    method === "update" ||
    method === "upsert" ||
    method === "create" ||
    method === "rpc" ||
    method === "query" ||
    method === "execute" ||
    (method === "set" && call.expression.getText().includes(".update("));

  if (!isDbMutation) return false;

  const text = call.getText();
  if (method === "query" || method === "execute") {
    return /\b(INSERT|UPDATE)\b/i.test(text) && BILLING_WORD_RE.test(text);
  }

  return BILLING_WORD_RE.test(text);
}
