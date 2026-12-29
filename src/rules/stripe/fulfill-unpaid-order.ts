import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalleeMethodName,
  getCalledUnits,
  getStringLiteral,
  makeFinding,
  type ProjectIndex,
  type SymbolUnit,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import {
  checksPaymentStatusGating,
  hasStripeSessionRetrieve,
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

function syncsSubscriptionStatusFromStripe(
  branch: CompletedBranch,
  helperUnits: SymbolUnit[],
): boolean {
  const branchText = branch.scopeNode.getText();
  const isSubscriptionModeOnly = /\.mode\s*===\s*["']subscription["']/.test(branchText);
  if (!isSubscriptionModeOnly) return false;

  return helperUnits.some(
    (h) => hasStripeSessionRetrieve(h.node) && /\bsubscription\.status\b/.test(h.node.getText()),
  );
}

export const fulfillUnpaidOrderRule: RuleImplementation = {
  id: "stripe/fulfill-unpaid-order",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];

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
          const syncsSubStatus = syncsSubscriptionStatusFromStripe(branch, branchHelpers);
          if (checkedHere || checkedInSameFile || checkedInHelper || syncsSubStatus) continue;

          findings.push(makeFinding(this.id, unit.file, branch.anchor));
        }
      }
    }

    return findings;
  },
};
