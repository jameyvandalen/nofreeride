import ts from "typescript";
import { findAll, makeFinding } from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { getHandlerFunctions } from "../billing/helpers.js";
import {
  findConstructEventCalls,
  isJsonStringifyCall,
  isRequestJsonCall,
  isStripeWebhookRoute,
} from "./helpers.js";

function unwrapAwaitAndParens(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (true) {
    if (
      ts.isParenthesizedExpression(current) ||
      ts.isAwaitExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isNonNullExpression(current)
    ) {
      current = current.expression;
    } else {
      return current;
    }
  }
}

function findParsedBodyVars(root: ts.Node, reqParamName: string | null): Set<string> {
  const vars = new Set<string>();
  for (const decl of findAll(root, ts.isVariableDeclaration)) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    const init = unwrapAwaitAndParens(decl.initializer);
    if (
      ts.isCallExpression(init) &&
      (isRequestJsonCall(init, reqParamName) || isJsonStringifyCall(init))
    ) {
      vars.add(decl.name.text);
    }
  }
  return vars;
}

export const webhookBodyParsedRule: RuleImplementation = {
  id: "stripe/webhook-body-parsed",
  run(files: ParsedSourceFile[]): Finding[] {
    const findings: Finding[] = [];

    for (const parsed of files) {
      if (!isStripeWebhookRoute(parsed)) continue;

      const constructCalls = findConstructEventCalls(parsed.sourceFile);
      if (constructCalls.length === 0) continue;

      const postFn = getHandlerFunctions(parsed).find((h) => h.name === "POST")?.node;
      const firstParam = postFn?.parameters[0];
      const reqParamName = firstParam && ts.isIdentifier(firstParam.name) ? firstParam.name.text : null;

      const parsedVars = findParsedBodyVars(parsed.sourceFile, reqParamName);
      let reported = false;

      for (const call of constructCalls) {
        const firstArg = call.arguments[0];
        if (!firstArg) continue;
        const unwrapped = unwrapAwaitAndParens(firstArg);

        const passesStringified = isJsonStringifyCall(unwrapped);
        const passesParsedVar = ts.isIdentifier(unwrapped) && parsedVars.has(unwrapped.text);
        const passesDirectJson =
          ts.isCallExpression(unwrapped) && isRequestJsonCall(unwrapped, reqParamName);

        if (passesStringified || passesParsedVar || passesDirectJson) {
          findings.push(makeFinding(this.id, parsed, call));
          reported = true;
          break;
        }
      }

      if (reported) continue;

      const directReqJson = findAll(parsed.sourceFile, ts.isCallExpression).find((call) =>
        isRequestJsonCall(call, reqParamName),
      );
      if (directReqJson) {
        findings.push(makeFinding(this.id, parsed, directReqJson));
      }
    }

    return findings;
  },
};
