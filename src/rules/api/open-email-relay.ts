import ts from "typescript";
import {
  createProjectIndex,
  getCalleeMethodName,
  makeFinding,
  type ProjectIndex,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import {
  type ClientInputs,
  collectClientInputs,
  findObjectPropertyAssignments,
  getClientFieldName,
  getHandlerFunctions,
} from "../billing/helpers.js";
import { checkAuthStatus, detectPaidApiCalls } from "./helpers.js";

const CONTENT_PROPS = new Set(["html", "text", "subject", "body"]);

function exprUsesClientInput(expr: ts.Expression, inputs: ClientInputs): boolean {
  if (getClientFieldName(expr, inputs)) return true;

  if (ts.isArrayLiteralExpression(expr)) {
    return expr.elements.some((el) => exprUsesClientInput(el, inputs));
  }

  if (ts.isTemplateExpression(expr)) {
    return expr.templateSpans.some((span) => exprUsesClientInput(span.expression, inputs));
  }

  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return exprUsesClientInput(expr.left, inputs) || exprUsesClientInput(expr.right, inputs);
  }

  return false;
}

function getEmailPayloadObjects(call: ts.CallExpression): ts.ObjectLiteralExpression[] {
  const firstArg = call.arguments[0];
  if (!firstArg) return [];

  if (getCalleeMethodName(call) === "send" && ts.isArrayLiteralExpression(firstArg)) {
    return firstArg.elements.filter(ts.isObjectLiteralExpression);
  }

  if (ts.isObjectLiteralExpression(firstArg)) {
    return [firstArg];
  }

  return [];
}

function isOpenRelayObject(obj: ts.ObjectLiteralExpression, inputs: ClientInputs): boolean {
  const props = findObjectPropertyAssignments(obj);
  const toProp = props.find((p) => p.name === "to");
  if (!toProp || !exprUsesClientInput(toProp.value, inputs)) return false;

  return props.some((p) => CONTENT_PROPS.has(p.name) && exprUsesClientInput(p.value, inputs));
}

export const openEmailRelayRule: RuleImplementation = {
  id: "api/open-email-relay",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];
    const seen = new Set<string>();

    for (const parsed of files) {
      for (const handler of getHandlerFunctions(parsed, idx)) {
        if (!handler.node.body) continue;

        const targetFile = handler.ownerFile;
        const resendCalls = detectPaidApiCalls(handler.node.body, targetFile.sourceFile).filter(
          (p) => p.provider === "Resend",
        );
        if (resendCalls.length === 0) continue;

        const { hasAuth } = checkAuthStatus(
          handler.node.body,
          targetFile,
          idx,
          handler.wrapperCalls,
        );
        if (hasAuth) continue;

        const inputs = collectClientInputs(handler.node, handler.isServerAction);
        if (!inputs.reqParamName && inputs.rootObjects.size === 0 && inputs.varsByName.size === 0) continue;

        for (const { call } of resendCalls) {
          const payloads = getEmailPayloadObjects(call);
          if (payloads.some((obj) => isOpenRelayObject(obj, inputs))) {
            const f = makeFinding(this.id, targetFile, call);
            const key = `${f.file}:${f.line}`;
            if (!seen.has(key)) {
              seen.add(key);
              findings.push(f);
            }
          }
        }
      }
    }

    return findings;
  },
};
