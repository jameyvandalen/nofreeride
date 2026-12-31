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
  type SymbolUnit,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { findObjectPropertyAssignments, unwrapExpr } from "../billing/helpers.js";
import {
  checksPaymentStatusGating,
  isStripeSdkCall,
  isStripeWebhookRoute,
  looksLikeBillingWrite,
  statementAlwaysExits,
} from "./helpers.js";

const FULFILL_FN_RE = /^(fulfill|grant|addCredit|credit|upgrade|activate|provision|unlock)/i;

interface CompletedBranch {
  anchor: ts.Node;
  scopeNode: ts.Node;
  afterPos?: number;
}

function findCheckoutCompletedBranches(root: ts.Node): CompletedBranch[] {
  const branches: CompletedBranch[] = [];

  for (const clause of findAll(root, ts.isCaseClause)) {
    if (getStringLiteral(clause.expression) !== "checkout.session.completed") continue;

    if (clause.statements.length === 0 && ts.isCaseBlock(clause.parent)) {
      const idx = clause.parent.clauses.indexOf(clause);
      const nextClause = clause.parent.clauses[idx + 1];
      if (nextClause && ts.isCaseClause(nextClause) && nextClause.statements.length > 0) {
        branches.push({ anchor: clause, scopeNode: nextClause });
        continue;
      }
    }

    branches.push({ anchor: clause, scopeNode: clause });
  }

  for (const ifStmt of findAll(root, ts.isIfStatement)) {
    const condText = ifStmt.expression.getText();
    const mentionsCompleted =
      condText.includes('"checkout.session.completed"') ||
      condText.includes("'checkout.session.completed'");
    if (!mentionsCompleted) continue;

    // Handle early-return guard: `if (event.type !== "checkout.session.completed") return;`
    const isNegatedGuard =
      (condText.includes("!==") || condText.includes("!=")) &&
      statementAlwaysExits(ifStmt.thenStatement) &&
      ts.isBlock(ifStmt.parent);

    if (isNegatedGuard) {
      branches.push({
        anchor: ifStmt,
        scopeNode: ifStmt.parent,
        afterPos: ifStmt.getEnd(),
      });
    } else {
      branches.push({ anchor: ifStmt, scopeNode: ifStmt.thenStatement });
    }
  }

  return branches;
}

function findFulfillmentCall(
  branch: CompletedBranch,
  helperUnits: SymbolUnit[],
): ts.CallExpression | null {
  const calls = findAll(branch.scopeNode, ts.isCallExpression).filter(
    (c) => branch.afterPos === undefined || c.getStart() >= branch.afterPos,
  );

  for (const call of calls) {
    if (looksLikeBillingWrite(call)) return call;
    const method = getCalleeMethodName(call);
    if (method && FULFILL_FN_RE.test(method)) return call;
  }

  for (const helper of helperUnits) {
    const write = findAll(helper.node, ts.isCallExpression).find(looksLikeBillingWrite);
    if (write) return calls[0] ?? write;
  }

  return null;
}

function calledSameFileChecksPaymentStatus(
  branch: CompletedBranch,
  sourceFile: ts.SourceFile,
): boolean {
  const calledNames = new Set(
    findAll(branch.scopeNode, ts.isCallExpression)
      .filter((c) => branch.afterPos === undefined || c.getStart() >= branch.afterPos)
      .map((call) => getCalleeMethodName(call))
      .filter((name): name is string => Boolean(name)),
  );
  if (calledNames.size === 0) return false;

  for (const fn of findAll(sourceFile, ts.isFunctionDeclaration)) {
    if (fn.name && calledNames.has(fn.name.text) && checksPaymentStatusGating(fn)) {
      return true;
    }
  }

  for (const decl of findAll(sourceFile, ts.isVariableDeclaration)) {
    if (
      ts.isIdentifier(decl.name) &&
      calledNames.has(decl.name.text) &&
      decl.initializer &&
      checksPaymentStatusGating(decl.initializer)
    ) {
      return true;
    }
  }

  return false;
}

const DB_MUTATION_METHODS = new Set([
  "insert",
  "update",
  "upsert",
  "create",
  "set",
  "query",
  "execute",
]);

function collectSameFileCalledDecls(branch: CompletedBranch, sourceFile: ts.SourceFile): ts.Node[] {
  const calledNames = new Set(
    findAll(branch.scopeNode, ts.isCallExpression)
      .filter((c) => branch.afterPos === undefined || c.getStart() >= branch.afterPos)
      .map((call) => getCalleeMethodName(call))
      .filter((name): name is string => Boolean(name)),
  );
  if (calledNames.size === 0) return [];

  const nodes: ts.Node[] = [];
  for (const fn of findAll(sourceFile, ts.isFunctionDeclaration)) {
    if (fn.name && calledNames.has(fn.name.text)) nodes.push(fn);
  }
  for (const decl of findAll(sourceFile, ts.isVariableDeclaration)) {
    if (ts.isIdentifier(decl.name) && calledNames.has(decl.name.text) && decl.initializer) {
      nodes.push(decl.initializer);
    }
  }
  return nodes;
}

function collectRetrievedSubscriptionVars(nodes: ts.Node[]): { hasRetrieve: boolean; vars: Set<string> } {
  let hasRetrieve = false;
  const vars = new Set<string>();

  for (const node of nodes) {
    for (const call of findAll(node, ts.isCallExpression)) {
      const name = getCalleeName(call);
      if (!name || !name.endsWith("subscriptions.retrieve")) continue;
      hasRetrieve = true;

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
        if (ts.isIdentifier(current.parent.name)) {
          vars.add(current.parent.name.text);
        }
      }
    }
  }

  // Also include helper function parameters when a retrieved subscription variable is passed into them.
  if (vars.size > 0) {
    for (const node of nodes) {
      if (
        (ts.isFunctionDeclaration(node) ||
          ts.isArrowFunction(node) ||
          ts.isFunctionExpression(node)) &&
        node.parameters.length > 0
      ) {
        for (const param of node.parameters) {
          if (ts.isIdentifier(param.name) && /sub/i.test(param.name.text)) {
            vars.add(param.name.text);
          }
        }
      }
    }
  }

  return { hasRetrieve, vars };
}

function referencesSubStatus(expr: ts.Expression, subVars: Set<string>): boolean {
  for (const access of findAll(expr, ts.isPropertyAccessExpression)) {
    if (access.name.text !== "status") continue;
    const base = unwrapExpr(access.expression);
    if (ts.isIdentifier(base) && subVars.has(base.text)) {
      return true;
    }
  }
  return false;
}

function persistsRetrievedSubStatus(nodes: ts.Node[], subVars: Set<string>): boolean {
  if (subVars.size === 0) return false;

  for (const node of nodes) {
    const statusPayloadVars = new Set<string>();
    for (const decl of findAll(node, ts.isVariableDeclaration)) {
      if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
      const props = findObjectPropertyAssignments(decl.initializer);
      if (props.some((p) => referencesSubStatus(p.value, subVars))) {
        statusPayloadVars.add(decl.name.text);
      }
    }

    for (const call of findAll(node, ts.isCallExpression)) {
      if (isStripeSdkCall(call)) continue;
      const method = getCalleeMethodName(call);
      if (!method || !DB_MUTATION_METHODS.has(method)) continue;

      const props = findObjectPropertyAssignments(call);
      if (props.some((p) => referencesSubStatus(p.value, subVars))) {
        return true;
      }

      if (statusPayloadVars.size > 0) {
        for (const arg of call.arguments) {
          const u = unwrapExpr(arg);
          if (ts.isIdentifier(u) && statusPayloadVars.has(u.text)) {
            return true;
          }
          if (
            findAll(u, ts.isIdentifier).some(
              (id) =>
                statusPayloadVars.has(id.text) &&
                !(ts.isPropertyAccessExpression(id.parent) && id.parent.name === id),
            )
          ) {
            return true;
          }
        }
      }
    }
  }

  return false;
}

function hasCreditGrantInNodes(nodes: ts.Node[]): boolean {
  return nodes.some((node) => {
    const text = node.getText();
    return /\bcredits\s*:\s*\{[^}]*\bincrement\b|\baddCredits\s*\(|\brpc\s*\(\s*["'][^"']*credit/i.test(
      text,
    );
  });
}

function syncsSubscriptionStatusFromStripe(
  branch: CompletedBranch,
  helperUnits: SymbolUnit[],
  sourceFile: ts.SourceFile,
): boolean {
  const branchText = branch.scopeNode.getText();
  const isSubscriptionBranch =
    /\.mode\s*===\s*["']subscription["']/.test(branchText) || /\.subscription\b/.test(branchText);
  if (!isSubscriptionBranch) return false;

  const sameFileNodes = collectSameFileCalledDecls(branch, sourceFile);
  const allNodes = [branch.scopeNode, ...helperUnits.map((h) => h.node), ...sameFileNodes];
  if (hasCreditGrantInNodes(allNodes)) return false;

  const { hasRetrieve, vars } = collectRetrievedSubscriptionVars(allNodes);
  if (!hasRetrieve) return false;

  return persistsRetrievedSubStatus(allNodes, vars);
}

const CARD_ONLY_NOTE =
  'Severity lowered to medium because every detected checkout.sessions.create call restricts payment_method_types to ["card"]. Enabling delayed payment methods (such as ACH or SEPA) makes this exploitable.';

function resolveCheckoutOptionsObject(
  arg: ts.Expression | undefined,
  sourceFile: ts.SourceFile,
): ts.ObjectLiteralExpression | null {
  if (!arg) return null;
  const u = unwrapExpr(arg);
  if (ts.isObjectLiteralExpression(u)) return u;
  if (ts.isIdentifier(u)) {
    const matches = findAll(sourceFile, ts.isVariableDeclaration).filter(
      (d) => ts.isIdentifier(d.name) && d.name.text === u.text && d.initializer !== undefined,
    );
    // Any use besides the declaration and this call could change the options.
    const uses = findAll(sourceFile, ts.isIdentifier).filter((id) => id.text === u.text);
    if (matches.length === 1 && uses.length === 2) {
      const init = unwrapExpr(matches[0]!.initializer!);
      if (ts.isObjectLiteralExpression(init)) return init;
    }
  }
  return null;
}

function isCardOnlyList(expr: ts.Expression): boolean {
  const arr = unwrapExpr(expr);
  if (!ts.isArrayLiteralExpression(arr) || arr.elements.length !== 1) return false;
  return getStringLiteral(unwrapExpr(arr.elements[0]!)) === "card";
}

// Return true only when at least one checkout.sessions.create exists and every detected one explicitly restricts payment methods to ["card"].
function allCheckoutsAreCardOnly(files: ParsedSourceFile[]): boolean {
  let checkoutCount = 0;

  for (const parsed of files) {
    for (const call of findAll(parsed.sourceFile, ts.isCallExpression)) {
      const name = getCalleeName(call);
      if (name?.endsWith("paymentLinks.create")) return false;
      if (!name || !name.endsWith("checkout.sessions.create")) continue;
      checkoutCount += 1;

      const opts = resolveCheckoutOptionsObject(call.arguments[0], parsed.sourceFile);
      if (!opts) return false;
      if (opts.properties.some(ts.isSpreadAssignment)) return false;

      const methodLists: ts.Expression[] = [];
      for (const prop of opts.properties) {
        if (!ts.isPropertyAssignment(prop)) continue;
        const propName = ts.isIdentifier(prop.name)
          ? prop.name.text
          : ts.isStringLiteral(prop.name)
            ? prop.name.text
            : null;
        if (propName === "automatic_payment_methods") return false;
        // Stripe SDK v23 renamed `payment_method_types` on Checkout sessions
        if (propName === "payment_method_types" || propName === "allowed_payment_method_types") {
          methodLists.push(prop.initializer);
        }
      }

      if (methodLists.length === 0 || !methodLists.every(isCardOnlyList)) return false;
    }
  }

  return checkoutCount > 0;
}

export const fulfillUnpaidOrderRule: RuleImplementation = {
  id: "stripe/fulfill-unpaid-order",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];
    const cardOnly = allCheckoutsAreCardOnly(files);

    for (const parsed of files) {
      if (!isStripeWebhookRoute(parsed)) continue;

      const helperUnits = getCalledUnits(parsed.sourceFile, parsed, idx);
      const unitNodes: SymbolUnit[] = [{ file: parsed, node: parsed.sourceFile }, ...helperUnits];

      for (const unit of unitNodes) {
        const branches = findCheckoutCompletedBranches(unit.node);
        for (const branch of branches) {
          const branchHelpers = getCalledUnits(branch.scopeNode, unit.file, idx);
          const fulfillCall = findFulfillmentCall(branch, branchHelpers);
          if (!fulfillCall) continue;

          const writeInScope =
            fulfillCall.getStart() >= branch.scopeNode.getStart() &&
            fulfillCall.getEnd() <= branch.scopeNode.getEnd()
              ? fulfillCall
              : undefined;

          const checkRoot =
            branch.afterPos === undefined &&
            ts.isIfStatement(branch.anchor) &&
            !(
              ts.isBinaryExpression(branch.anchor.expression) &&
              branch.anchor.expression.operatorToken.kind === ts.SyntaxKind.BarBarToken
            )
              ? branch.anchor
              : branch.scopeNode;
          const checkedHere = checksPaymentStatusGating(checkRoot, writeInScope, unit.node);
          const checkedInSameFile = calledSameFileChecksPaymentStatus(branch, unit.file.sourceFile);
          const checkedInHelper = branchHelpers.some((h) =>
            checksPaymentStatusGating(h.node, undefined, h.file.sourceFile),
          );
          const syncsSubStatus = syncsSubscriptionStatusFromStripe(
            branch,
            branchHelpers,
            unit.file.sourceFile,
          );
          if (checkedHere || checkedInSameFile || checkedInHelper || syncsSubStatus) continue;

          findings.push(
            cardOnly
              ? makeFinding(this.id, unit.file, branch.anchor, CARD_ONLY_NOTE, "medium")
              : makeFinding(this.id, unit.file, branch.anchor),
          );
        }
      }
    }

    return findings;
  },
};
