import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalleeMethodName,
  getLocalImportBindings,
  makeFinding,
  type ProjectIndex,
  resolveExportedDeclaration,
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
import { detectPaidApiCalls } from "./helpers.js";

const AI_PROVIDERS = new Set(["Vercel AI SDK", "OpenAI", "Anthropic", "Gemini", "DeepSeek", "OpenRouter"]);
const ENUM_VALIDATOR_RE =
  /\b(z\s*\.\s*enum|z\s*\.\s*literal|v\s*\.\s*picklist|yup\s*\.\s*string\s*\(\s*\)\s*\.\s*oneOf)\s*\(/;

function getModelClientField(expr: ts.Expression, inputs: ClientInputs): string | null {
  const direct = getClientFieldName(expr, inputs);
  if (direct) return direct;

  if (ts.isCallExpression(expr) && expr.arguments[0]) {
    return getClientFieldName(expr.arguments[0], inputs);
  }

  return null;
}

function schemaValidatesModelField(root: ts.Node, fieldName: string): boolean {
  for (const prop of findObjectPropertyAssignments(root)) {
    if (prop.name !== fieldName && prop.name !== "model" && !/model/i.test(prop.name)) continue;
    if (ENUM_VALIDATOR_RE.test(prop.value.getText())) {
      return true;
    }
  }

  for (const decl of findAll(root, ts.isVariableDeclaration)) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    if (/model/i.test(decl.name.text) && ENUM_VALIDATOR_RE.test(decl.initializer.getText())) {
      return true;
    }
  }

  return false;
}

function importedSchemaValidatesModel(
  fnBody: ts.Node,
  parsed: ParsedSourceFile,
  project: ProjectIndex,
  fieldName: string,
): boolean {
  const bindings = new Map(getLocalImportBindings(parsed, project).map((b) => [b.localName, b]));
  for (const call of findAll(fnBody, ts.isCallExpression)) {
    const method = getCalleeMethodName(call);
    if (method !== "parse" && method !== "safeParse") continue;
    if (!ts.isPropertyAccessExpression(call.expression)) continue;
    if (!ts.isIdentifier(call.expression.expression)) continue;

    const binding = bindings.get(call.expression.expression.text);
    if (!binding) continue;
    const resolved = resolveExportedDeclaration(binding.target, binding.importedName, project);
    if (resolved && schemaValidatesModelField(resolved.node, fieldName)) {
      return true;
    }
  }
  return false;
}

function hasModelAllowlist(
  fnBody: ts.Node,
  parsed: ParsedSourceFile,
  project: ProjectIndex,
  fieldName: string,
): boolean {
  const fnText = fnBody.getText();

  if (schemaValidatesModelField(fnBody, fieldName)) {
    return true;
  }
  if (/\.(parse|safeParse)\s*\(/.test(fnText)) {
    if (schemaValidatesModelField(parsed.sourceFile, fieldName)) return true;
    if (importedSchemaValidatesModel(fnBody, parsed, project, fieldName)) return true;
  }

  for (const call of findAll(fnBody, ts.isCallExpression)) {
    const method = getCalleeMethodName(call);
    if (method !== "includes" && method !== "has") continue;
    const argText = call.arguments[0]?.getText() ?? "";
    if (argText.includes(fieldName) || /model/i.test(argText)) {
      return true;
    }
  }

  for (const sw of findAll(fnBody, ts.isSwitchStatement)) {
    const exprText = sw.expression.getText();
    if (exprText.includes(fieldName) || /model/i.test(exprText)) {
      return true;
    }
  }

  return false;
}

export const clientChosenModelRule: RuleImplementation = {
  id: "api/client-chosen-model",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];
    const seen = new Set<string>();

    for (const parsed of files) {
      for (const handler of getHandlerFunctions(parsed, idx)) {
        if (!handler.node.body) continue;

        const targetFile = handler.ownerFile;
        const inputs = collectClientInputs(handler.node, handler.isServerAction);
        if (!inputs.reqParamName && inputs.rootObjects.size === 0 && inputs.varsByName.size === 0) continue;

        const paidCalls = detectPaidApiCalls(handler.node.body, targetFile.sourceFile).filter((p) =>
          AI_PROVIDERS.has(p.provider),
        );

        for (const { call } of paidCalls) {
          const props = findObjectPropertyAssignments(call);
          const modelProp = props.find((p) => p.name === "model");
          if (!modelProp) continue;

          const clientField = getModelClientField(modelProp.value, inputs);
          if (!clientField) continue;

          if (hasModelAllowlist(handler.node.body, targetFile, idx, clientField)) continue;

          const f = makeFinding(this.id, targetFile, modelProp.node);
          const key = `${f.file}:${f.line}:${f.column}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push(f);
          }
        }
      }
    }

    return findings;
  },
};
