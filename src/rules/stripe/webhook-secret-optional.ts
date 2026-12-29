import ts from "typescript";
import { findAll, getStringLiteral, makeFinding } from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { findConstructEventCalls } from "./helpers.js";

function isEmptyFallbackExpr(expr: ts.Expression): boolean {
  if (getStringLiteral(expr) === "") return true;
  if (ts.isBinaryExpression(expr)) {
    const op = expr.operatorToken.kind;
    if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) {
      return getStringLiteral(expr.right) === "";
    }
  }
  return false;
}

function statementExits(stmt: ts.Statement): boolean {
  if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true;
  if (ts.isBlock(stmt)) {
    return stmt.statements.some((s) => ts.isReturnStatement(s) || ts.isThrowStatement(s));
  }
  return false;
}

function checksVarIsEmpty(cond: ts.Expression, varName: string): boolean {
  const text = cond.getText().replace(/\s+/g, "");
  return (
    text === `!${varName}` ||
    text === `${varName}===""` ||
    text === `${varName}===''` ||
    text === `${varName}==""` ||
    text === `${varName}==''` ||
    text === `${varName}.length===0` ||
    text === `!${varName}.trim()` ||
    text.includes(`!${varName}||`) ||
    text.includes(`||!${varName}`)
  );
}

function hasGuardBeforeCall(
  sourceFile: ts.SourceFile,
  varName: string,
  callPos: number,
): boolean {
  const ifs = findAll(sourceFile, ts.isIfStatement);
  for (const ifStmt of ifs) {
    if (ifStmt.getEnd() > callPos) continue;
    if (checksVarIsEmpty(ifStmt.expression, varName) && statementExits(ifStmt.thenStatement)) {
      return true;
    }
  }
  return false;
}

function findEnclosingSoftSecretIf(
  call: ts.CallExpression,
  secretText: string,
): ts.IfStatement | null {
  let current: ts.Node | undefined = call.parent;
  while (current) {
    if (ts.isIfStatement(current)) {
      const condText = current.expression.getText().replace(/\s+/g, "");
      const targetText = secretText.replace(/\s+/g, "");
      const matchesSecret =
        condText === targetText ||
        condText.includes("STRIPE_WEBHOOK_SECRET") ||
        (targetText.length > 0 && condText === `${targetText}!==undefined`);

      if (matchesSecret) {
        const inThen =
          call.getStart() >= current.thenStatement.getStart() &&
          call.getEnd() <= current.thenStatement.getEnd();
        if (inThen) {
          const elseExits = current.elseStatement ? statementExits(current.elseStatement) : false;
          if (!elseExits) return current;
        }
      }
    }
    current = current.parent;
  }
  return null;
}

function findVarInitializer(sourceFile: ts.SourceFile, varName: string): ts.Expression | null {
  const decls = findAll(sourceFile, ts.isVariableDeclaration);
  for (const decl of decls) {
    if (ts.isIdentifier(decl.name) && decl.name.text === varName && decl.initializer) {
      return decl.initializer;
    }
  }
  return null;
}

export const webhookSecretOptionalRule: RuleImplementation = {
  id: "stripe/webhook-secret-optional",
  run(files: ParsedSourceFile[]): Finding[] {
    const findings: Finding[] = [];

    for (const parsed of files) {
      const constructCalls = findConstructEventCalls(parsed.sourceFile);
      if (constructCalls.length === 0) continue;

      for (const call of constructCalls) {
        const secretArg = call.arguments[2];
        if (!secretArg) continue;

        const unwrapped = ts.isNonNullExpression(secretArg) ? secretArg.expression : secretArg;

        // Pattern 1: constructEvent(..., ..., secret ?? "") directly inline
        if (isEmptyFallbackExpr(unwrapped)) {
          findings.push(makeFinding(this.id, parsed, secretArg));
          continue;
        }

        // Pattern 2: const secret = process.env.STRIPE_WEBHOOK_SECRET ?? "" with no guard before verify
        if (ts.isIdentifier(unwrapped)) {
          const init = findVarInitializer(parsed.sourceFile, unwrapped.text);
          if (init && isEmptyFallbackExpr(init)) {
            if (!hasGuardBeforeCall(parsed.sourceFile, unwrapped.text, call.getStart())) {
              findings.push(makeFinding(this.id, parsed, secretArg));
              continue;
            }
          }
        }

        // Pattern 3: if (secret) { constructEvent(...) } without failing closed in else
        const softIf = findEnclosingSoftSecretIf(call, unwrapped.getText());
        if (softIf) {
          findings.push(makeFinding(this.id, parsed, softIf));
        }
      }
    }

    return findings;
  },
};
