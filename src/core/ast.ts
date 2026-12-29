import { existsSync, readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import ts from "typescript";
import { V1_RULES } from "./rules-meta.js";
import type { ParsedSourceFile } from "./runner.js";
import type { Finding } from "./types.js";

const RULES_BY_ID = new Map(V1_RULES.map((rule) => [rule.id, rule]));

export interface PathAlias {
  prefix: string;
  targets: string[];
}

export interface ProjectIndex {
  filesByPath: Map<string, ParsedSourceFile>;
  aliases: PathAlias[];
}

export function getPosition(sourceFile: ts.SourceFile, node: ts.Node): { line: number; column: number } {
  const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  return { line: pos.line + 1, column: pos.character + 1 };
}

export function makeFinding(
  ruleId: string,
  parsed: ParsedSourceFile,
  node: ts.Node,
  note?: string,
  severityOverride?: Finding["severity"],
): Finding {
  const meta = RULES_BY_ID.get(ruleId);
  if (!meta) {
    throw new Error(`Unknown rule metadata: ${ruleId}`);
  }
  const { line, column } = getPosition(parsed.sourceFile, node);
  return {
    ruleId: meta.id,
    title: meta.title,
    severity: severityOverride ?? meta.severity,
    category: meta.category,
    file: parsed.file,
    line,
    column,
    risk: meta.risk,
    fix: meta.fix,
    ...(note ? { note } : {}),
  };
}

// Iterative traversal avoids call-stack overflows on deeply nested expressions.
export function walk(root: ts.Node, visit: (current: ts.Node) => void): void {
  const stack: ts.Node[] = [root];
  while (stack.length > 0) {
    const node = stack.pop()!;
    visit(node);
    const children: ts.Node[] = [];
    ts.forEachChild(node, (child) => {
      children.push(child);
    });
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push(children[i]!);
    }
  }
}

export function findAll<T extends ts.Node>(
  root: ts.Node,
  predicate: (node: ts.Node) => node is T,
): T[] {
  const matches: T[] = [];
  walk(root, (node) => {
    if (predicate(node)) matches.push(node);
  });
  return matches;
}

export function getCalleeName(call: ts.CallExpression): string | null {
  const expr = call.expression;
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    return getPropertyChain(expr);
  }
  return null;
}

export function getPropertyChain(node: ts.Expression): string | null {
  const parts: string[] = [];
  let current: ts.Expression = node;
  while (ts.isPropertyAccessExpression(current)) {
    parts.push(current.name.text);
    current = current.expression;
  }
  if (ts.isIdentifier(current)) {
    parts.push(current.text);
  } else if (parts.length === 0) {
    return null;
  }
  return parts.reverse().join(".");
}

export function getCalleeMethodName(call: ts.CallExpression): string | null {
  const expr = call.expression;
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
  return null;
}

export function getStringLiteral(node: ts.Expression | undefined): string | null {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  return null;
}

export function isAppRouterRouteFile(relPath: string): boolean {
  return /(^|\/)app\/.+\/route\.(ts|tsx|js|jsx|mjs)$/.test(relPath);
}

export function isAppRouterPageFile(relPath: string): boolean {
  return /(^|\/)app\/.+\/page\.(ts|tsx|js|jsx)$/.test(relPath);
}

export function hasBlockDirective(
  statements: ts.NodeArray<ts.Statement>,
  directive: "use client" | "use server",
): boolean {
  for (const stmt of statements) {
    if (!ts.isExpressionStatement(stmt)) break;
    const text = getStringLiteral(stmt.expression);
    if (!text) break;
    if (text === directive) return true;
  }
  return false;
}

export function hasDirective(sourceFile: ts.SourceFile, directive: "use client" | "use server"): boolean {
  return hasBlockDirective(sourceFile.statements, directive);
}

export function loadTsConfigPaths(targetDir: string): PathAlias[] {
  const aliases: PathAlias[] = [];
  for (const name of ["tsconfig.json", "jsconfig.json"]) {
    const configPath = join(targetDir, name);
    if (!existsSync(configPath)) continue;
    try {
      const parsed = ts.readConfigFile(configPath, (p) => readFileSync(p, "utf8"));
      if (parsed.error || !parsed.config) continue;
      const compilerOptions = parsed.config.compilerOptions as
        | { baseUrl?: string; paths?: Record<string, string[]> }
        | undefined;
      const baseUrl = (compilerOptions?.baseUrl ?? ".").replace(/^\.\//, "").replace(/\/$/, "");
      const paths = compilerOptions?.paths ?? {};
      for (const [pattern, rawTargets] of Object.entries(paths)) {
        if (!Array.isArray(rawTargets)) continue;
        const prefix = pattern.endsWith("*") ? pattern.slice(0, -1) : pattern;
        const targets = rawTargets.map((t) => {
          const clean = t.replace(/^\.\//, "").replace(/\*$/, "");
          return baseUrl && baseUrl !== "." ? posix.join(baseUrl, clean) : clean;
        });
        aliases.push({ prefix, targets });
      }
      break;
    } catch {
      continue;
    }
  }
  return aliases;
}

export function createProjectIndex(files: ParsedSourceFile[], aliases: PathAlias[] = []): ProjectIndex {
  return {
    filesByPath: new Map(files.map((f) => [f.file, f])),
    aliases,
  };
}

export function indexFilesByPath(files: ParsedSourceFile[]): Map<string, ParsedSourceFile> {
  return new Map(files.map((f) => [f.file, f]));
}

function tryResolveCandidate(basePath: string, filesByPath: Map<string, ParsedSourceFile>): ParsedSourceFile | null {
  const normalized = posix.normalize(basePath).replace(/^\.\//, "");
  const withoutJsExt = normalized.replace(/\.(mjs|cjs|js|jsx)$/, "");
  const candidates = [
    normalized,
    `${withoutJsExt}.ts`,
    `${withoutJsExt}.tsx`,
    `${withoutJsExt}.js`,
    `${withoutJsExt}.jsx`,
    `${withoutJsExt}/index.ts`,
    `${withoutJsExt}/index.tsx`,
    `${withoutJsExt}/index.js`,
  ];

  for (const candidate of candidates) {
    const hit = filesByPath.get(candidate);
    if (hit) return hit;
  }
  return null;
}

function getAliasRoots(fromFile: string): string[] {
  const roots: string[] = [];
  const segments = fromFile.split("/");
  for (let i = segments.length - 1; i >= 1; i--) {
    const prefix = segments.slice(0, i).join("/");
    roots.push(`${prefix}/src`);
    roots.push(prefix);
  }
  roots.push("src");
  roots.push("");
  return roots;
}

export function resolveImportTarget(
  fromFile: string,
  specifier: string,
  indexOrMap: ProjectIndex | Map<string, ParsedSourceFile>,
): ParsedSourceFile | null {
  const filesByPath = indexOrMap instanceof Map ? indexOrMap : indexOrMap.filesByPath;
  const aliases = indexOrMap instanceof Map ? [] : indexOrMap.aliases;

  if (specifier.startsWith(".")) {
    const dir = dirname(fromFile);
    return tryResolveCandidate(posix.join(dir, specifier), filesByPath);
  }

  for (const alias of aliases) {
    if (!alias.prefix || !specifier.startsWith(alias.prefix)) continue;
    const rest = specifier.slice(alias.prefix.length);
    for (const target of alias.targets) {
      const hit = tryResolveCandidate(`${target}${rest}`, filesByPath);
      if (hit) return hit;
    }
  }

  if (specifier.startsWith("@/") || specifier.startsWith("~/")) {
    const subPath = specifier.slice(2);
    for (const root of getAliasRoots(fromFile)) {
      const candidate = root ? `${root}/${subPath}` : subPath;
      const hit = tryResolveCandidate(candidate, filesByPath);
      if (hit) return hit;
    }
  }

  return null;
}

export interface LocalImportBinding {
  localName: string;
  importedName: string;
  target: ParsedSourceFile;
}

export function getLocalImportBindings(
  parsed: ParsedSourceFile,
  indexOrMap: ProjectIndex | Map<string, ParsedSourceFile>,
): LocalImportBinding[] {
  const bindings: LocalImportBinding[] = [];

  for (const stmt of parsed.sourceFile.statements) {
    if (!ts.isImportDeclaration(stmt) || !stmt.importClause) continue;
    const specifier = getStringLiteral(stmt.moduleSpecifier);
    if (!specifier) continue;

    const target = resolveImportTarget(parsed.file, specifier, indexOrMap);
    if (!target) continue;

    if (stmt.importClause.name) {
      bindings.push({
        localName: stmt.importClause.name.text,
        importedName: "default",
        target,
      });
    }

    const named = stmt.importClause.namedBindings;
    if (named && ts.isNamedImports(named)) {
      for (const el of named.elements) {
        bindings.push({
          localName: el.name.text,
          importedName: el.propertyName ? el.propertyName.text : el.name.text,
          target,
        });
      }
    } else if (named && ts.isNamespaceImport(named)) {
      bindings.push({
        localName: named.name.text,
        importedName: "*",
        target,
      });
    }
  }

  return bindings;
}

export function getReExportedTargets(
  parsed: ParsedSourceFile,
  indexOrMap: ProjectIndex | Map<string, ParsedSourceFile>,
): { exportedName: string; importedName: string; target: ParsedSourceFile }[] {
  const results: { exportedName: string; importedName: string; target: ParsedSourceFile }[] = [];

  for (const stmt of parsed.sourceFile.statements) {
    if (!ts.isExportDeclaration(stmt) || !stmt.moduleSpecifier) continue;
    const specifier = getStringLiteral(stmt.moduleSpecifier);
    if (!specifier) continue;

    const target = resolveImportTarget(parsed.file, specifier, indexOrMap);
    if (!target) continue;

    if (!stmt.exportClause) {
      results.push({ exportedName: "*", importedName: "*", target });
    } else if (ts.isNamedExports(stmt.exportClause)) {
      for (const el of stmt.exportClause.elements) {
        results.push({
          exportedName: el.name.text,
          importedName: el.propertyName ? el.propertyName.text : el.name.text,
          target,
        });
      }
    }
  }

  return results;
}

export interface CalledLocalSymbol {
  target: ParsedSourceFile;
  importedName: string;
  localName: string;
}

export function getCalledLocalSymbols(
  root: ts.Node,
  parsed: ParsedSourceFile,
  indexOrMap: ProjectIndex | Map<string, ParsedSourceFile>,
): CalledLocalSymbol[] {
  const bindings = getLocalImportBindings(parsed, indexOrMap);
  if (bindings.length === 0) return [];

  const bindingMap = new Map<string, LocalImportBinding>();
  for (const b of bindings) {
    bindingMap.set(b.localName, b);
  }

  const seen = new Set<string>();
  const called: CalledLocalSymbol[] = [];

  for (const call of findAll(root, ts.isCallExpression)) {
    let binding: LocalImportBinding | undefined;
    let memberName: string | null = null;

    if (ts.isIdentifier(call.expression)) {
      binding = bindingMap.get(call.expression.text);
    } else if (
      ts.isPropertyAccessExpression(call.expression) &&
      ts.isIdentifier(call.expression.expression)
    ) {
      binding = bindingMap.get(call.expression.expression.text);
      memberName = call.expression.name.text;
    }

    if (!binding) continue;
    const symbolName =
      binding.importedName === "*" && memberName ? memberName : binding.importedName;
    const key = `${binding.target.file}#${symbolName}`;
    if (!seen.has(key)) {
      seen.add(key);
      called.push({ target: binding.target, importedName: symbolName, localName: binding.localName });
    }
  }

  return called;
}

export function getCalledLocalFiles(
  root: ts.Node,
  parsed: ParsedSourceFile,
  indexOrMap: ProjectIndex | Map<string, ParsedSourceFile>,
): ParsedSourceFile[] {
  const files = new Map<string, ParsedSourceFile>();
  for (const sym of getCalledLocalSymbols(root, parsed, indexOrMap)) {
    files.set(sym.target.file, sym.target);
  }
  return [...files.values()];
}

export function findDirectDeclarationInFile(
  sourceFile: ts.SourceFile,
  name: string,
): ts.Node | null {
  if (name === "*") return sourceFile;

  for (const stmt of sourceFile.statements) {
    if (ts.isFunctionDeclaration(stmt)) {
      if (name === "default") {
        const isDefault = ts.getModifiers(stmt)?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
        if (isDefault) return stmt;
      } else if (stmt.name?.text === name) {
        return stmt;
      }
    }

    if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.name.text === name && decl.initializer) {
          return decl.initializer;
        }
      }
    }

    if (name === "default" && ts.isExportAssignment(stmt)) {
      return stmt.expression;
    }
  }

  return null;
}

/**
 * Resolves a symbol declaration in `target`, following up to 2 barrel re-export hops
 * (e.g. `@/lib/auth` -> `lib/auth/index.ts` -> `lib/auth/session.ts`).
 */
export function resolveExportedDeclaration(
  target: ParsedSourceFile,
  name: string,
  indexOrMap?: ProjectIndex | Map<string, ParsedSourceFile>,
  depth = 0,
): { file: ParsedSourceFile; node: ts.Node } | null {
  const direct = findDirectDeclarationInFile(target.sourceFile, name);
  if (direct) {
    // Handle `import { x } from "./y"; export const foo = x;`
    if (ts.isIdentifier(direct) && indexOrMap && depth < 2) {
      const imp = getLocalImportBindings(target, indexOrMap).find((b) => b.localName === direct.text);
      if (imp) {
        return resolveExportedDeclaration(imp.target, imp.importedName, indexOrMap, depth + 1);
      }
    }
    return { file: target, node: direct };
  }

  if (!indexOrMap || depth >= 2) return null;

  for (const re of getReExportedTargets(target, indexOrMap)) {
    if (re.exportedName === name) {
      const hit = resolveExportedDeclaration(re.target, re.importedName, indexOrMap, depth + 1);
      if (hit) return hit;
    } else if (re.exportedName === "*") {
      const hit = resolveExportedDeclaration(re.target, name, indexOrMap, depth + 1);
      if (hit) return hit;
    }
  }

  return null;
}

export interface SymbolUnit {
  file: ParsedSourceFile;
  node: ts.Node;
}

/**
 * Imported helpers called from `root`, plus the functions they call in their own file.
 * Unrelated functions in the same helper file are not included.
 */
export function getCalledUnits(root: ts.Node, parsed: ParsedSourceFile, project: ProjectIndex): SymbolUnit[] {
  const queue: SymbolUnit[] = getCalledLocalSymbols(root, parsed, project).map(
    (sym) =>
      resolveExportedDeclaration(sym.target, sym.importedName, project) ?? {
        file: sym.target,
        node: sym.target.sourceFile,
      },
  );
  const addSameFileCallees = (node: ts.Node, file: ParsedSourceFile): void => {
    if (ts.isSourceFile(node)) return;
    for (const call of findAll(node, ts.isCallExpression)) {
      if (!ts.isIdentifier(call.expression)) continue;
      const decl = findDirectDeclarationInFile(file.sourceFile, call.expression.text);
      if (decl) queue.push({ file, node: decl });
    }
  };
  addSameFileCallees(root, parsed);

  const seen = new Set<ts.Node>([root]);
  const units: SymbolUnit[] = [];
  while (queue.length > 0) {
    const unit = queue.shift()!;
    if (seen.has(unit.node)) continue;
    seen.add(unit.node);
    units.push(unit);
    addSameFileCallees(unit.node, unit.file);
  }
  return units;
}

export function findNamedDeclarationInFile(
  sourceFile: ts.SourceFile,
  name: string,
): ts.Node | null {
  return findDirectDeclarationInFile(sourceFile, name);
}

export function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
}
