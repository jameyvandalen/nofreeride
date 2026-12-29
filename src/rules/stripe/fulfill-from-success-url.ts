import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalleeName,
  getCalledUnits,
  isAppRouterPageFile,
  isAppRouterRouteFile,
  makeFinding,
  type ProjectIndex,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { findObjectPropertyAssignments, unwrapExpr } from "../billing/helpers.js";
import {
  checksPaymentStatusGating,
  hasStripeSessionRetrieve,
  isStripeWebhookRoute,
  looksLikeBillingWrite,
  statementAlwaysExits,
} from "./helpers.js";

const SUCCESS_PATH_RE = /(success|thank-?you|checkout\/complete|payment\/return)/i;
const WEBHOOK_PATH_RE = /(^|\/)webhooks?(\/|$)/i;
const SUCCESS_QUERY_READ_RE =
  /(?:searchParams(?:\.get\s*\(\s*["']|\s*\.\s*))(session_id|checkout_session_id|paid|success|payment_intent)\b/i;
// Next.js 16 async searchParams destructuring: `const { success, session_id } = await searchParams`
const AWAIT_SEARCH_PARAMS_DESTRUCT_RE =
  /\{[^}]*\b(session_id|checkout_session_id|paid|success|payment_intent)\b[^}]*\}\s*=\s*(?:await\s+)?searchParams\b/i;

function readsSearchParams(text: string): boolean {
  return (
    /\bsearchParams\b/.test(text) ||
    /\buseSearchParams\s*\(/.test(text) ||
    /\.searchParams\.get\s*\(/.test(text)
  );
}

function verifiesWebhookTokenOrSig(text: string): boolean {
  return /\b(verify\w*(Webhook|Signature|Token)|timingSafeEqual|constructEvent)\b/.test(text);
}

function looksLikeSuccessEndpoint(parsed: ParsedSourceFile): boolean {
  if (isStripeWebhookRoute(parsed)) return false;
  if (WEBHOOK_PATH_RE.test(parsed.file)) return false;
  if (!isAppRouterPageFile(parsed.file) && !isAppRouterRouteFile(parsed.file)) return false;
  if (!readsSearchParams(parsed.text)) return false;
  if (verifiesWebhookTokenOrSig(parsed.text)) return false;

  return (
    SUCCESS_PATH_RE.test(parsed.file) ||
    SUCCESS_QUERY_READ_RE.test(parsed.text) ||
    AWAIT_SEARCH_PARAMS_DESTRUCT_RE.test(parsed.text)
  );
}

function collectRetrievedSubStatusSources(nodes: ts.Node[]): {
  subVars: Set<string>;
  statusVars: Set<string>;
} {
  const subVars = new Set<string>();
  const statusVars = new Set<string>();

  for (const node of nodes) {
    for (const call of findAll(node, ts.isCallExpression)) {
      const name = getCalleeName(call);
      if (!name || !name.endsWith("subscriptions.retrieve")) continue;

      let current: ts.Node = call;
      while (
        current.parent &&
        (ts.isAwaitExpression(current.parent) ||
          ts.isParenthesizedExpression(current.parent) ||
          ts.isAsExpression(current.parent) ||
          ts.isNonNullExpression(current.parent))
      ) {
        current = current.parent;
      }

      if (current.parent && ts.isVariableDeclaration(current.parent)) {
        const declName = current.parent.name;
        if (ts.isIdentifier(declName)) {
          subVars.add(declName.text);
        } else if (ts.isObjectBindingPattern(declName)) {
          for (const el of declName.elements) {
            const propName = el.propertyName ? el.propertyName.getText() : el.name.getText();
            if (propName === "status" && ts.isIdentifier(el.name)) {
              statusVars.add(el.name.text);
            }
          }
        }
      }
    }

    if (subVars.size > 0) {
      for (const decl of findAll(node, ts.isVariableDeclaration)) {
        if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
        const init = unwrapExpr(decl.initializer);
        if (
          ts.isPropertyAccessExpression(init) &&
          init.name.text === "status" &&
          ts.isIdentifier(unwrapExpr(init.expression)) &&
          subVars.has((unwrapExpr(init.expression) as ts.Identifier).text)
        ) {
          statusVars.add(decl.name.text);
        }
      }
    }
  }

  return { subVars, statusVars };
}

function exprChecksSubscriptionStatus(
  expr: ts.Expression,
  subVars: Set<string>,
  statusVars: Set<string>,
): boolean {
  for (const prop of findAll(expr, ts.isPropertyAccessExpression)) {
    if (prop.name.text !== "status") continue;
    const base = unwrapExpr(prop.expression);
    if (ts.isIdentifier(base) && subVars.has(base.text)) {
      return true;
    }
  }
  for (const id of findAll(expr, ts.isIdentifier)) {
    if (!statusVars.has(id.text)) continue;
    if (ts.isPropertyAccessExpression(id.parent) && id.parent.name === id) continue;
    if (ts.isPropertyAssignment(id.parent) && id.parent.name === id) continue;
    return true;
  }
  return false;
}

function checksSubscriptionStatusGating(
  root: ts.Node,
  subVars: Set<string>,
  statusVars: Set<string>,
  writeNode?: ts.Node,
): boolean {
  if (subVars.size === 0 && statusVars.size === 0) return false;

  for (const ifStmt of findAll(root, ts.isIfStatement)) {
    if (!exprChecksSubscriptionStatus(ifStmt.expression, subVars, statusVars)) continue;

    if (statementAlwaysExits(ifStmt.thenStatement)) {
      if (!writeNode || ifStmt.getEnd() <= writeNode.getStart()) {
        return true;
      }
    }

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
      const callsInBranch = findAll(ifStmt.thenStatement, ts.isCallExpression);
      const nonLogCall = callsInBranch.some((c) => !/^(console|logger|log)\./i.test(getCalleeName(c) ?? ""));
      if (nonLogCall) return true;
    }
  }

  for (const sw of findAll(root, ts.isSwitchStatement)) {
    if (!exprChecksSubscriptionStatus(sw.expression, subVars, statusVars)) continue;
    if (!writeNode || (writeNode.getStart() >= sw.getStart() && writeNode.getEnd() <= sw.getEnd())) {
      return true;
    }
  }

  return false;
}

function writePersistsSubscriptionStatus(
  writeCall: ts.CallExpression,
  subVars: Set<string>,
  statusVars: Set<string>,
): boolean {
  if (subVars.size === 0 && statusVars.size === 0) return false;
  for (const prop of findObjectPropertyAssignments(writeCall)) {
    const val = unwrapExpr(prop.value);
    if (
      ts.isPropertyAccessExpression(val) &&
      val.name.text === "status" &&
      ts.isIdentifier(unwrapExpr(val.expression)) &&
      subVars.has((unwrapExpr(val.expression) as ts.Identifier).text)
    ) {
      return true;
    }
    if (ts.isIdentifier(val) && statusVars.has(val.text)) {
      return true;
    }
  }
  return false;
}

export const fulfillFromSuccessUrlRule: RuleImplementation = {
  id: "stripe/fulfill-from-success-url",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];

    for (const parsed of files) {
      if (!looksLikeSuccessEndpoint(parsed)) continue;

      const helperNodes = getCalledUnits(parsed.sourceFile, parsed, idx).map((u) => u.node);
      const unitNodes: ts.Node[] = [parsed.sourceFile, ...helperNodes];

      const directWrite = findAll(parsed.sourceFile, ts.isCallExpression).find(looksLikeBillingWrite);
      const helperWrite = helperNodes
        .map((helper) => ({
          helper,
          write: findAll(helper, ts.isCallExpression).find(looksLikeBillingWrite),
        }))
        .find((entry) => entry.write);

      if (!directWrite && !helperWrite) continue;

      const retrievesStripeSession = unitNodes.some((u) => hasStripeSessionRetrieve(u));
      const verifiedPaid = directWrite
        ? checksPaymentStatusGating(parsed.sourceFile, directWrite)
        : helperWrite
          ? checksPaymentStatusGating(helperWrite.helper, helperWrite.write) ||
            helperNodes.some((n) => n !== helperWrite.helper && checksPaymentStatusGating(n)) ||
            checksPaymentStatusGating(parsed.sourceFile)
          : false;

      const { subVars, statusVars } = collectRetrievedSubStatusSources(unitNodes);
      const targetWrite = directWrite ?? helperWrite?.write;
      const syncsStatus = targetWrite
        ? writePersistsSubscriptionStatus(targetWrite, subVars, statusVars)
        : false;
      const verifiedSubStatus = directWrite
        ? checksSubscriptionStatusGating(parsed.sourceFile, subVars, statusVars, directWrite)
        : helperWrite
          ? checksSubscriptionStatusGating(helperWrite.helper, subVars, statusVars, helperWrite.write) ||
            checksSubscriptionStatusGating(parsed.sourceFile, subVars, statusVars)
          : false;

      if (retrievesStripeSession && (verifiedPaid || syncsStatus || verifiedSubStatus)) continue;

      const anchor =
        directWrite ?? findAll(parsed.sourceFile, ts.isCallExpression)[0] ?? parsed.sourceFile;
      const note = retrievesStripeSession
        ? "Session was retrieved from Stripe, but payment_status does not appear to gate fulfillment."
        : undefined;
      findings.push(makeFinding(this.id, parsed, anchor, note));
    }

    return findings;
  },
};
