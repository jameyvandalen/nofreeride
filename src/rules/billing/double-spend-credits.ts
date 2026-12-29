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

const BALANCE_FIELD_RE =
  /\b(credits|currentCredits|credit_balance|creditBalance|credits_remaining|creditsRemaining|balance|currentBalance|remaining_credits|remainingCredits|quota)\b/;
const BALANCE_GETTER_RE = /\b(get|fetch|load|read)(User)?(Credits|Balance|Quota)\s*\(/i;
// Only atomic deduction RPC names (NOT read RPCs like `rpc("get_credits")` or `rpc("log_usage")`).
const ATOMIC_DEDUCT_RPC_RE =
  /^(deduct|decrement|spend|debit|consume|charge|use)_?(user_?)?(credits?|balance|quota)\b|\b(deduct|decrement|spend|debit|consume)_(credits?|balance|quota)\b/i;

const COMPARISON_OPS = new Set([
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
]);

function hasPrismaAtomicDecrementWithBalanceGuard(fnBody: ts.Node): boolean {
  for (const call of findAll(fnBody, ts.isCallExpression)) {
    const method = getCalleeMethodName(call);
    if (method !== "updateMany" && method !== "update") continue;
    const arg = call.arguments[0];
    if (!arg || !ts.isObjectLiteralExpression(arg)) continue;

    const props = findObjectPropertyAssignments(arg);
    const hasDecrement = props.some(
      (p) =>
        BALANCE_FIELD_RE.test(p.name) &&
        ts.isObjectLiteralExpression(p.value) &&
        findObjectPropertyAssignments(p.value).some((sub) => sub.name === "decrement"),
    );
    if (!hasDecrement) continue;

    // Require `gte` specifically on a balance field (NOT e.g. `createdAt: { gte: ... }`).
    const hasBalanceGte = props.some(
      (p) =>
        BALANCE_FIELD_RE.test(p.name) &&
        ts.isObjectLiteralExpression(p.value) &&
        findObjectPropertyAssignments(p.value).some((sub) => sub.name === "gte" || sub.name === "gt"),
    );
    if (hasBalanceGte) return true;
  }
  return false;
}

function hasAtomicProtection(fnBody: ts.Node): boolean {
  for (const call of findAll(fnBody, ts.isCallExpression)) {
    if (getCalleeMethodName(call) !== "rpc") continue;
    const rpcName = getStringLiteral(call.arguments[0]);
    if (rpcName && ATOMIC_DEDUCT_RPC_RE.test(rpcName)) {
      return true;
    }
  }

  const sqlLiterals = findAll(
    fnBody,
    (n): n is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral | ts.TemplateExpression =>
      ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateExpression(n),
  );
  for (const lit of sqlLiterals) {
    const sqlText = lit.getText();
    if (/\bFOR\s+UPDATE\b/i.test(sqlText)) return true;
    if (/\bUPDATE\b[\s\S]*\bWHERE\b[\s\S]*(>=|>)/i.test(sqlText)) return true;
  }

  if (hasPrismaAtomicDecrementWithBalanceGuard(fnBody)) return true;

  return false;
}

function hasBalanceReadAndCheck(fnBody: ts.Node): boolean {
  const text = fnBody.getText();
  const hasDirectDbRead =
    /\.(select|findUnique|findFirst|single|maybeSingle)\s*\(/.test(text) &&
    BALANCE_FIELD_RE.test(text);
  const hasHelperRead =
    BALANCE_GETTER_RE.test(text) ||
    /\.rpc\s*\(\s*["']get_?(user_?)?(credits?|balance|quota)["']/i.test(text);
  if (!hasDirectDbRead && !hasHelperRead) return false;

  // Track boolean flags derived from balance comparisons: `const ok = credits >= cost; if (!ok) ...`
  const balanceBoolVars = new Set<string>();
  for (const decl of findAll(fnBody, ts.isVariableDeclaration)) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    const init = decl.initializer;
    const hasBalanceCmp = findAll(
      init,
      (n): n is ts.BinaryExpression =>
        ts.isBinaryExpression(n) && COMPARISON_OPS.has(n.operatorToken.kind),
    ).some(
      (cmp) => BALANCE_FIELD_RE.test(cmp.left.getText()) || BALANCE_FIELD_RE.test(cmp.right.getText()),
    );
    if (hasBalanceCmp) {
      balanceBoolVars.add(decl.name.text);
    }
  }

  for (const ifStmt of findAll(fnBody, ts.isIfStatement)) {
    const exprText = ifStmt.expression.getText();

    // Pattern 1: direct comparison on either side (`credits < cost`, `cost > user.credits`, `(user?.credits ?? 0) < cost`)
    const comparisons = findAll(
      ifStmt.expression,
      (n): n is ts.BinaryExpression =>
        ts.isBinaryExpression(n) && COMPARISON_OPS.has(n.operatorToken.kind),
    );
    for (const cmp of comparisons) {
      if (BALANCE_FIELD_RE.test(cmp.left.getText()) || BALANCE_FIELD_RE.test(cmp.right.getText())) {
        return true;
      }
    }

    // Pattern 2: truthiness guard like `if (!user.credits)` or `if (!credits)`
    if (BALANCE_FIELD_RE.test(exprText)) {
      return true;
    }

    // Pattern 3: `const ok = credits >= cost; if (!ok)`
    for (const boolVar of balanceBoolVars) {
      if (new RegExp(`\\b${boolVar}\\b`).test(exprText)) {
        return true;
      }
    }
  }

  return false;
}

function isSubtractionExpr(expr: ts.Expression): boolean {
  if (ts.isParenthesizedExpression(expr)) return isSubtractionExpr(expr.expression);
  return ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.MinusToken;
}

function collectSubtractedBalanceVars(fnBody: ts.Node): Set<string> {
  const vars = new Set<string>();
  for (const decl of findAll(fnBody, ts.isVariableDeclaration)) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    if (isSubtractionExpr(decl.initializer) && BALANCE_FIELD_RE.test(decl.initializer.getText())) {
      vars.add(decl.name.text);
    }
  }
  return vars;
}

function isUnguardedDecrementObject(expr: ts.Expression): boolean {
  if (!ts.isObjectLiteralExpression(expr)) return false;
  return findObjectPropertyAssignments(expr).some((p) => p.name === "decrement");
}

function findNonAtomicSubtractUpdate(fnBody: ts.Node): ts.CallExpression | null {
  const subtractedVars = collectSubtractedBalanceVars(fnBody);
  const calls = findAll(fnBody, ts.isCallExpression);

  for (const call of calls) {
    const method = getCalleeMethodName(call);
    if (method !== "update" && method !== "set") continue;

    const firstArg = call.arguments[0];
    if (!firstArg || !ts.isObjectLiteralExpression(firstArg)) continue;

    for (const prop of findObjectPropertyAssignments(firstArg)) {
      if (!BALANCE_FIELD_RE.test(prop.name)) continue;

      const isInlineSubtract = isSubtractionExpr(prop.value);
      const isSubtractedVar = ts.isIdentifier(prop.value) && subtractedVars.has(prop.value.text);
      const isUnguardedPrismaDecrement = isUnguardedDecrementObject(prop.value);

      if (isInlineSubtract || isSubtractedVar || isUnguardedPrismaDecrement) {
        return call;
      }
    }
  }

  return null;
}

function getAllFunctions(sourceFile: ts.SourceFile): ts.FunctionLikeDeclaration[] {
  return findAll(
    sourceFile,
    (node): node is ts.FunctionLikeDeclaration =>
      (ts.isFunctionDeclaration(node) ||
        ts.isArrowFunction(node) ||
        ts.isFunctionExpression(node) ||
        ts.isMethodDeclaration(node)) &&
      node.body !== undefined,
  );
}

export const doubleSpendCreditsRule: RuleImplementation = {
  id: "billing/double-spend-credits",
  run(files: ParsedSourceFile[]): Finding[] {
    const findings: Finding[] = [];

    for (const parsed of files) {
      if (hasDirective(parsed.sourceFile, "use client")) continue;

      const reportedLines = new Set<number>();
      for (const fn of getAllFunctions(parsed.sourceFile)) {
        if (!fn.body) continue;
        if (hasAtomicProtection(fn.body)) continue;
        if (!hasBalanceReadAndCheck(fn.body)) continue;

        const updateCall = findNonAtomicSubtractUpdate(fn.body);
        if (!updateCall) continue;

        const finding = makeFinding(this.id, parsed, updateCall);
        if (!reportedLines.has(finding.line)) {
          reportedLines.add(finding.line);
          findings.push(finding);
        }
      }
    }

    return findings;
  },
};
