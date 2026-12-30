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
import { findObjectPropertyAssignments, unwrapExpr } from "./helpers.js";

const BALANCE_FIELD_RE =
  /\b(credits|currentCredits|credit_balance|creditBalance|credits_remaining|creditsRemaining|balance|currentBalance|remaining_credits|remainingCredits|quota|tokens|currentTokens|token_balance|tokenBalance|tokens_remaining|tokensRemaining|remaining_tokens|remainingTokens)\b/;
const BALANCE_GETTER_RE = /\b(get|fetch|load|read)(User)?(Credits|Balance|Quota|Tokens)\s*\(/i;
// Only atomic deduction RPC names (NOT read RPCs or singular token helpers like `consume_token`)
const ATOMIC_DEDUCT_RPC_RE =
  /^(deduct|decrement|spend|debit|consume|charge|use)_?(user_?)?(credits?|balance|quota|tokens)\b|\b(deduct|decrement|spend|debit|consume)_(credits?|balance|quota|tokens)\b/i;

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
    /\.rpc\s*\(\s*["']get_?(user_?)?(credits?|balance|quota|tokens)["']/i.test(text);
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

function normalizeAmountText(raw: string): string {
  let s = raw.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    s = s.slice(1, -1).trim();
  }
  return s.replace(/\s+/g, "");
}

function parseNonNegativeNumber(text: string): number | null {
  if (!/^\d+(?:\.\d+)?$/.test(text)) return null;
  const n = Number(text);
  return Number.isFinite(n) ? n : null;
}

function isSqlTaggedTemplate(node: ts.Node): node is ts.TaggedTemplateExpression {
  if (!ts.isTaggedTemplateExpression(node)) return false;
  const tag = unwrapExpr(node.tag);
  if (ts.isIdentifier(tag)) return tag.text === "sql";
  if (ts.isPropertyAccessExpression(tag)) return tag.name.text === "sql";
  return false;
}

type TemplateSegment = { kind: "text"; text: string } | { kind: "expr"; text: string };

function getTemplateSegments(tpl: ts.TemplateLiteral): TemplateSegment[] {
  if (ts.isNoSubstitutionTemplateLiteral(tpl)) {
    return [{ kind: "text", text: tpl.text }];
  }
  const segs: TemplateSegment[] = [{ kind: "text", text: tpl.head.text }];
  for (const span of tpl.templateSpans) {
    segs.push({ kind: "expr", text: unwrapExpr(span.expression).getText() });
    segs.push({ kind: "text", text: span.literal.text });
  }
  return segs;
}

function extractSqlDecrementAmount(expr: ts.Expression): string | null {
  const u = unwrapExpr(expr);
  if (!isSqlTaggedTemplate(u)) return null;
  const segs = getTemplateSegments(u.template);

  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]!;
    if (seg.kind === "expr" && BALANCE_FIELD_RE.test(seg.text)) {
      const next = segs[i + 1];
      if (next?.kind === "text") {
        const match = next.text.match(/^(?:,\s*0)?\s*\)?\s*-\s*(.*)$/s);
        if (match) {
          const rest = match[1]!.trim().replace(/^\(+/, "");
          const numMatch = rest.match(/^(\d+(?:\.\d+)?)/);
          if (numMatch) return numMatch[1]!;
          if (rest === "" && segs[i + 2]?.kind === "expr") {
            return normalizeAmountText(segs[i + 2]!.text);
          }
          return "*";
        }
      }
    }
    if (seg.kind === "text") {
      const textMatch = seg.text.match(
        new RegExp(`(?:${BALANCE_FIELD_RE.source})\\s*\\)?\\s*-\\s*(?:(\\d+(?:\\.\\d+)?)|$)`, "s"),
      );
      if (textMatch) {
        if (textMatch[2]) return textMatch[2];
        if (segs[i + 1]?.kind === "expr") {
          return normalizeAmountText(segs[i + 1]!.text);
        }
      }
    }
  }

  return null;
}

function extractSqlBalanceGuards(
  tpl: ts.TaggedTemplateExpression,
): Array<{ op: ">=" | ">"; rhs: string }> {
  const fullText = tpl.template.getText();
  if (/\bOR\b/i.test(fullText)) return [];

  const segs = getTemplateSegments(tpl.template);
  const guards: Array<{ op: ">=" | ">"; rhs: string }> = [];

  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]!;
    if (seg.kind === "expr" && BALANCE_FIELD_RE.test(seg.text)) {
      const next = segs[i + 1];
      if (next?.kind === "text") {
        const match = next.text.match(/^\s*\)?\s*(>=|>)\s*(.*)$/s);
        if (match) {
          const op = match[1] as ">=" | ">";
          const rest = match[2]!.trim().replace(/^\(+/, "");
          const numMatch = rest.match(/^(\d+(?:\.\d+)?)/);
          if (numMatch) {
            guards.push({ op, rhs: numMatch[1]! });
          } else if (rest === "" && segs[i + 2]?.kind === "expr") {
            guards.push({ op, rhs: normalizeAmountText(segs[i + 2]!.text) });
          }
        }
      }
    }
    if (seg.kind === "text") {
      const re = new RegExp(
        `(?:${BALANCE_FIELD_RE.source})\\s*\\)?\\s*(>=|>)\\s*(?:(\\d+(?:\\.\\d+)?)|$)`,
        "gs",
      );
      for (const m of seg.text.matchAll(re)) {
        const op = m[2] as ">=" | ">";
        if (m[3]) {
          guards.push({ op, rhs: m[3] });
        } else if (segs[i + 1]?.kind === "expr") {
          guards.push({ op, rhs: normalizeAmountText(segs[i + 1]!.text) });
        }
      }
    }
  }

  return guards;
}

function guardCoversDeduction(
  op: ">=" | ">",
  guardRhs: string,
  deductedAmount: string,
): boolean {
  if (deductedAmount === "*") return false;
  const g = normalizeAmountText(guardRhs);
  const d = normalizeAmountText(deductedAmount);
  if (g === d) return true;

  const guardNum = parseNonNegativeNumber(g);
  const deductNum = parseNonNegativeNumber(d);
  if (guardNum === null || deductNum === null) return false;

  if (op === ">=") {
    return guardNum >= deductNum;
  }
  // Strict `>` only safely covers integer deductions when guard >= deducted - 1 (for example `> 0` for `- 1`).
  return Number.isInteger(guardNum) && Number.isInteger(deductNum) && guardNum >= deductNum - 1;
}

function isInsideOrCall(node: ts.Node, stopAt: ts.Node): boolean {
  let current: ts.Node | undefined = node.parent;
  while (current && current !== stopAt) {
    if (ts.isCallExpression(current) && getCalleeMethodName(current) === "or") {
      return true;
    }
    current = current.parent;
  }
  return false;
}

function findChainedWhereCall(setCall: ts.CallExpression): ts.CallExpression | null {
  let current: ts.Node = setCall;
  while (
    current.parent &&
    ts.isPropertyAccessExpression(current.parent) &&
    current.parent.expression === current &&
    current.parent.parent &&
    ts.isCallExpression(current.parent.parent)
  ) {
    const outerCall = current.parent.parent;
    if (current.parent.name.text === "where") {
      return outerCall;
    }
    current = outerCall;
  }
  return null;
}

function hasAtomicDrizzleWhereGuard(
  setCall: ts.CallExpression,
  deductedAmount: string,
): boolean {
  const whereCall = findChainedWhereCall(setCall);
  if (!whereCall) return false;

  for (const arg of whereCall.arguments) {
    for (const call of findAll(arg, ts.isCallExpression)) {
      if (isInsideOrCall(call, whereCall)) continue;
      const method = getCalleeMethodName(call);
      if (method !== "gte" && method !== "gt") continue;
      const col = call.arguments[0];
      const rhs = call.arguments[1];
      if (!col || !rhs) continue;
      if (!BALANCE_FIELD_RE.test(col.getText())) continue;
      const op = method === "gte" ? ">=" : ">";
      if (guardCoversDeduction(op, unwrapExpr(rhs).getText(), deductedAmount)) {
        return true;
      }
    }

    for (const tpl of findAll(arg, isSqlTaggedTemplate)) {
      if (isInsideOrCall(tpl, whereCall)) continue;
      const guards = extractSqlBalanceGuards(tpl);
      if (guards.some((g) => guardCoversDeduction(g.op, g.rhs, deductedAmount))) {
        return true;
      }
    }
  }

  return false;
}

function collectSubtractedBalanceVars(fnBody: ts.Node): Map<string, string | null> {
  const vars = new Map<string, string | null>();
  for (const decl of findAll(fnBody, ts.isVariableDeclaration)) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    if (isSubtractionExpr(decl.initializer) && BALANCE_FIELD_RE.test(decl.initializer.getText())) {
      vars.set(decl.name.text, null);
      continue;
    }
    const sqlAmount = extractSqlDecrementAmount(decl.initializer);
    if (sqlAmount !== null) {
      vars.set(decl.name.text, sqlAmount);
    }
  }
  return vars;
}

function isUnguardedDecrementObject(expr: ts.Expression): boolean {
  if (!ts.isObjectLiteralExpression(expr)) return false;
  return findObjectPropertyAssignments(expr).some((p) => p.name === "decrement");
}

function isSerializableValue(expr: ts.Expression): boolean {
  const unwrapped = unwrapExpr(expr);
  const str = getStringLiteral(unwrapped);
  if (str && /^serializable$/i.test(str)) return true;
  if (ts.isPropertyAccessExpression(unwrapped) && /^serializable$/i.test(unwrapped.name.text)) {
    return true;
  }
  if (ts.isIdentifier(unwrapped) && /^serializable$/i.test(unwrapped.text)) return true;
  return false;
}

function hasSerializableTransactionOption(txCall: ts.CallExpression): boolean {
  for (const rawArg of txCall.arguments) {
    const arg = unwrapExpr(rawArg);
    if (isSerializableValue(arg)) return true;
    if (!ts.isObjectLiteralExpression(arg)) continue;
    const props = findObjectPropertyAssignments(arg);
    if (props.some((p) => p.name === "isolationLevel" && isSerializableValue(p.value))) {
      return true;
    }
  }
  return false;
}

const TX_READ_METHODS = new Set([
  "select",
  "findUnique",
  "findFirst",
  "findUniqueOrThrow",
  "findFirstOrThrow",
  "single",
  "maybeSingle",
  "first",
]);

function getRootReceiverName(call: ts.CallExpression): string | null {
  let expr: ts.Expression = unwrapExpr(call.expression);
  while (true) {
    if (ts.isPropertyAccessExpression(expr)) {
      expr = unwrapExpr(expr.expression);
    } else if (ts.isCallExpression(expr)) {
      expr = unwrapExpr(expr.expression);
    } else {
      break;
    }
  }
  return ts.isIdentifier(expr) ? expr.text : null;
}

function hasTxBalanceRead(txBody: ts.Node, txParamName: string): boolean {
  for (const call of findAll(txBody, ts.isCallExpression)) {
    const method = getCalleeMethodName(call);
    if (!method || !TX_READ_METHODS.has(method)) continue;
    if (getRootReceiverName(call) === txParamName) {
      return true;
    }
  }
  return false;
}

// Only exempt updates whose read, check, and write all use the Serializable callbacks tx handle
function isInsideSerializableTransaction(updateCall: ts.CallExpression): boolean {
  const writeReceiver = getRootReceiverName(updateCall);
  if (!writeReceiver) return false;

  let current: ts.Node | undefined = updateCall.parent;

  while (current) {
    if (ts.isCallExpression(current)) {
      const method = getCalleeMethodName(current);
      if (
        (method === "$transaction" || method === "transaction") &&
        hasSerializableTransactionOption(current)
      ) {
        const txCallback = current.arguments
          .map(unwrapExpr)
          .find(
            (arg): arg is ts.ArrowFunction | ts.FunctionExpression =>
              (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) &&
              arg.body !== undefined &&
              updateCall.getStart() >= arg.body.getStart() &&
              updateCall.getEnd() <= arg.body.getEnd(),
          );
        const firstParam = txCallback?.parameters[0];
        const txParamName =
          firstParam && ts.isIdentifier(firstParam.name) ? firstParam.name.text : null;
        if (
          txCallback &&
          txParamName &&
          writeReceiver === txParamName &&
          hasTxBalanceRead(txCallback.body, txParamName) &&
          hasBalanceReadAndCheck(txCallback.body)
        ) {
          return true;
        }
      }
    }

    current = current.parent;
  }

  return false;
}

function findNonAtomicSubtractUpdate(fnBody: ts.Node): ts.CallExpression | null {
  const subtractedVars = collectSubtractedBalanceVars(fnBody);
  const calls = findAll(fnBody, ts.isCallExpression);

  for (const call of calls) {
    const method = getCalleeMethodName(call);
    if (method !== "update" && method !== "set") continue;
    if (isInsideSerializableTransaction(call)) continue;

    const firstArg = call.arguments[0];
    if (!firstArg || !ts.isObjectLiteralExpression(firstArg)) continue;

    for (const prop of findObjectPropertyAssignments(firstArg)) {
      if (!BALANCE_FIELD_RE.test(prop.name)) continue;

      const isInlineSubtract = isSubtractionExpr(prop.value);
      const isSubtractedVar = ts.isIdentifier(prop.value) && subtractedVars.has(prop.value.text);
      const isUnguardedPrismaDecrement = isUnguardedDecrementObject(prop.value);
      const sqlDecrementAmount =
        extractSqlDecrementAmount(prop.value) ??
        (ts.isIdentifier(prop.value) ? (subtractedVars.get(prop.value.text) ?? null) : null);

      if (sqlDecrementAmount !== null) {
        if (method === "set" && hasAtomicDrizzleWhereGuard(call, sqlDecrementAmount)) {
          continue;
        }
        return call;
      }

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
