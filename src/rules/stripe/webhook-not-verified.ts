import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalledUnits,
  getLocalImportBindings,
  getReExportedTargets,
  makeFinding,
  type ProjectIndex,
  resolveExportedDeclaration,
  type SymbolUnit,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import {
  findPostHandler,
  hasEffectiveConstructEvent,
  isRequestJsonCall,
  isStripeWebhookRoute,
} from "./helpers.js";

function findReExportedPostDecls(
  parsed: ParsedSourceFile,
  project: ProjectIndex,
): SymbolUnit[] {
  const targets: SymbolUnit[] = [];

  for (const re of getReExportedTargets(parsed, project)) {
    if (re.exportedName === "POST" || re.exportedName === "*") {
      const resolved = resolveExportedDeclaration(re.target, re.importedName, project);
      targets.push(resolved ?? { file: re.target, node: re.target.sourceFile });
    }
  }

  const bindings = new Map(getLocalImportBindings(parsed, project).map((b) => [b.localName, b]));
  for (const stmt of parsed.sourceFile.statements) {
    if (!ts.isVariableStatement(stmt)) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || decl.name.text !== "POST" || !decl.initializer) continue;
      if (ts.isIdentifier(decl.initializer)) {
        const binding = bindings.get(decl.initializer.text);
        if (binding) {
          const resolved = resolveExportedDeclaration(binding.target, binding.importedName, project);
          targets.push(resolved ?? { file: binding.target, node: binding.target.sourceFile });
        }
      }
    }
  }

  return targets;
}

export const webhookNotVerifiedRule: RuleImplementation = {
  id: "stripe/webhook-not-verified",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];

    for (const parsed of files) {
      if (!isStripeWebhookRoute(parsed)) continue;

      if (hasEffectiveConstructEvent(parsed.sourceFile)) continue;

      const delegatedDecls = findReExportedPostDecls(parsed, idx);
      const verifiedInDelegated = delegatedDecls.some(
        (unit) =>
          hasEffectiveConstructEvent(unit.node) ||
          getCalledUnits(unit.node, unit.file, idx).some((c) => hasEffectiveConstructEvent(c.node)),
      );
      if (verifiedInDelegated) continue;

      const calledUnits = getCalledUnits(parsed.sourceFile, parsed, idx);
      if (calledUnits.some((u) => hasEffectiveConstructEvent(u.node))) continue;

      const reqJsonCall = findAll(parsed.sourceFile, ts.isCallExpression).find((c) =>
        isRequestJsonCall(c),
      );
      const anchor = reqJsonCall ?? findPostHandler(parsed.sourceFile) ?? parsed.sourceFile;
      findings.push(makeFinding(this.id, parsed, anchor));
    }

    return findings;
  },
};
