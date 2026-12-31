import ts from "typescript";
import {
  findAll,
  getCalleeMethodName,
  getCalleeName,
  getLocalImportBindings,
  getReExportedTargets,
  getStringLiteral,
  hasBlockDirective,
  hasDirective,
  isAppRouterRouteFile,
  type ProjectIndex,
  resolveExportedDeclaration,
  walk,
} from "../../core/ast.js";
import type { ParsedSourceFile } from "../../core/runner.js";
import { statementAlwaysExits } from "../stripe/helpers.js";

export interface ScopedRoot {
  scopeNode: ts.Node;
  name: string;
}

export interface ScopedVar {
  scopeNode: ts.Node;
  varName: string;
  fieldName: string;
}

export interface ClientInputs {
  rootObjects: Set<string>;
  varsByName: Map<string, string>;
  formDataVars: Set<string>;
  reqParamName: string | null;
  scopedRoots: ScopedRoot[];
  scopedVars: ScopedVar[];
}

export interface DiscoveredHandler {
  node: ts.FunctionLikeDeclaration;
  ownerFile: ParsedSourceFile;
  name: string;
  isServerAction: boolean;
  wrapperCalls: ts.CallExpression[];
}

const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

export function unwrapExpr(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (true) {
    if (
      ts.isParenthesizedExpression(current) ||
      ts.isAwaitExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isSatisfiesExpression(current) ||
      ts.isNonNullExpression(current) ||
      ts.isTypeAssertionExpression(current)
    ) {
      current = current.expression;
    } else {
      return current;
    }
  }
}

function collectCallChainWrappers(call: ts.CallExpression): ts.CallExpression[] {
  const chain: ts.CallExpression[] = [call];
  let expr = call.expression;
  while (true) {
    if (ts.isCallExpression(expr)) {
      chain.push(expr);
      expr = expr.expression;
    } else if (ts.isPropertyAccessExpression(expr) && ts.isCallExpression(expr.expression)) {
      chain.push(expr.expression);
      expr = expr.expression.expression;
    } else {
      break;
    }
  }
  return chain;
}

function findLocalFunctionByName(
  sourceFile: ts.SourceFile,
  name: string,
  visited = new Set<string>(),
): { fn: ts.FunctionLikeDeclaration; wrappers: ts.CallExpression[] } | null {
  if (visited.has(name)) return null;
  visited.add(name);

  for (const stmt of sourceFile.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === name && stmt.body) {
      return { fn: stmt, wrappers: [] };
    }
    if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.name.text === name && decl.initializer) {
          const hit = extractWrappedHandler(decl.initializer, sourceFile, [], visited);
          if (hit) return hit;
        }
      }
    }
  }
  return null;
}

function extractWrappedHandler(
  expr: ts.Expression,
  sourceFile: ts.SourceFile,
  wrappers: ts.CallExpression[] = [],
  visited = new Set<string>(),
): { fn: ts.FunctionLikeDeclaration; wrappers: ts.CallExpression[] } | null {
  const unwrapped = unwrapExpr(expr);
  if (ts.isArrowFunction(unwrapped) || ts.isFunctionExpression(unwrapped)) {
    return { fn: unwrapped, wrappers };
  }

  // `withAuth(handler)` where `handler` is declared in the same file.
  if (ts.isIdentifier(unwrapped) && wrappers.length > 0) {
    const local = findLocalFunctionByName(sourceFile, unwrapped.text, visited);
    if (local) {
      return { fn: local.fn, wrappers: [...wrappers, ...local.wrappers] };
    }
  }

  // `withAuth(async (req) => ...)`, `withAuth({ ... })(handler)`, `authActionClient.schema(...).action(...)`
  if (ts.isCallExpression(unwrapped)) {
    const nextWrappers = [...wrappers, ...collectCallChainWrappers(unwrapped)];
    for (const arg of unwrapped.arguments) {
      const inner = extractWrappedHandler(arg, sourceFile, nextWrappers, visited);
      if (inner) return inner;
    }
  }

  return null;
}

function isNextSafeActionChain(wrappers: ts.CallExpression[]): boolean {
  return wrappers.some((w) => {
    const method = getCalleeMethodName(w);
    const text = w.expression.getText();
    return method === "action" && /actionClient/i.test(text);
  });
}

/**
 * Discovers entry handlers in a file:
 * - Directly exported functions (`export async function POST`, `export const POST = async () => ...`)
 * - Wrapped exports (`withAuth(async (req) => ...)`, `withAuth(handler)`, `withAuth({})(fn)`, `authActionClient.action(...)`)
 * - Re-exported local and imported handlers (`export { handler as POST }`, `export { POST } from "@/lib/chat"`, `export const POST = importedHandler`)
 * - `(async (req) => ...) satisfies Handler`
 * - Inline `"use server"` actions nested inside pages or components
 */
export function getHandlerFunctions(
  parsed: ParsedSourceFile,
  project?: ProjectIndex,
): DiscoveredHandler[] {
  const { sourceFile } = parsed;
  const isRoute = isAppRouterRouteFile(parsed.file);
  const isFileServerAction = hasDirective(sourceFile, "use server");
  const handlers: DiscoveredHandler[] = [];
  const seen = new Set<ts.FunctionLikeDeclaration>();

  const addHandler = (
    fn: ts.FunctionLikeDeclaration,
    ownerFile: ParsedSourceFile,
    name: string,
    isServerAction: boolean,
    wrapperCalls: ts.CallExpression[],
  ): void => {
    if (!fn.body || seen.has(fn)) return;
    seen.add(fn);
    const treatAsAction = isServerAction || isNextSafeActionChain(wrapperCalls);
    handlers.push({ node: fn, ownerFile, name, isServerAction: treatAsAction, wrapperCalls });
  };

  if (isRoute || isFileServerAction) {
    const importBindings = project
      ? new Map(getLocalImportBindings(parsed, project).map((b) => [b.localName, b]))
      : new Map();

    for (const stmt of sourceFile.statements) {
      const isExported =
        ts.canHaveModifiers(stmt) &&
        Boolean(ts.getModifiers(stmt)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));

      if (isExported && ts.isFunctionDeclaration(stmt) && stmt.body) {
        addHandler(stmt, parsed, stmt.name?.text ?? "default", isFileServerAction, []);
        continue;
      }

      if (isExported && ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
          const wrapped = extractWrappedHandler(decl.initializer, sourceFile);
          if (wrapped) {
            addHandler(wrapped.fn, parsed, decl.name.text, isFileServerAction, wrapped.wrappers);
            continue;
          }
          const unwrapped = unwrapExpr(decl.initializer);
          if (ts.isIdentifier(unwrapped)) {
            const local = findLocalFunctionByName(sourceFile, unwrapped.text);
            if (local) {
              addHandler(local.fn, parsed, decl.name.text, isFileServerAction, local.wrappers);
              continue;
            }
            const imp = importBindings.get(unwrapped.text);
            if (imp && project) {
              const resolved = resolveExportedDeclaration(imp.target, imp.importedName, project);
              if (resolved) {
                const targetFn = extractFunctionFromDecl(resolved.node, resolved.file.sourceFile);
                if (targetFn) {
                  addHandler(targetFn.fn, resolved.file, decl.name.text, isFileServerAction, targetFn.wrappers);
                }
              }
            }
          }
        }
        continue;
      }

      // `export { handler as POST }` (local) OR `export { POST } from "@/lib/chat"` (re-export)
      if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        if (!stmt.moduleSpecifier) {
          for (const el of stmt.exportClause.elements) {
            const localName = el.propertyName ? el.propertyName.text : el.name.text;
            const local = findLocalFunctionByName(sourceFile, localName);
            if (local) {
              addHandler(local.fn, parsed, el.name.text, isFileServerAction, local.wrappers);
            }
          }
        } else if (project && isRoute) {
          for (const re of getReExportedTargets(parsed, project)) {
            if (re.exportedName !== "*" && !HTTP_METHODS.has(re.exportedName)) continue;
            const resolved = resolveExportedDeclaration(re.target, re.importedName, project);
            if (!resolved) continue;
            const targetFn = extractFunctionFromDecl(resolved.node, resolved.file.sourceFile);
            if (targetFn) {
              addHandler(targetFn.fn, resolved.file, re.exportedName, false, targetFn.wrappers);
            }
          }
        }
      }
    }
  }

  // Inline `"use server"` actions inside any page/component/helper file.
  const allFns = findAll(
    sourceFile,
    (node): node is ts.FunctionLikeDeclaration =>
      (ts.isFunctionDeclaration(node) ||
        ts.isArrowFunction(node) ||
        ts.isFunctionExpression(node)) &&
      node.body !== undefined &&
      ts.isBlock(node.body),
  );

  for (const fn of allFns) {
    if (fn.body && ts.isBlock(fn.body) && hasBlockDirective(fn.body.statements, "use server")) {
      const fnName = ts.isFunctionDeclaration(fn) && fn.name ? fn.name.text : "inlineAction";
      addHandler(fn, parsed, fnName, true, []);
    }
  }

  return handlers;
}

function extractFunctionFromDecl(
  node: ts.Node,
  sourceFile: ts.SourceFile,
): { fn: ts.FunctionLikeDeclaration; wrappers: ts.CallExpression[] } | null {
  if (ts.isFunctionDeclaration(node) && node.body) {
    return { fn: node, wrappers: [] };
  }
  if (ts.isExpression(node)) {
    return extractWrappedHandler(node, sourceFile);
  }
  return null;
}

function getRequestParamName(fn: ts.FunctionLikeDeclaration, isServerAction: boolean): string | null {
  if (isServerAction) return null;
  const firstParam = fn.parameters[0];
  if (firstParam && ts.isIdentifier(firstParam.name)) {
    return firstParam.name.text;
  }
  return null;
}

function isRequestMethodCall(
  call: ts.CallExpression,
  reqParamName: string | null,
  methods: readonly string[],
): boolean {
  if (!ts.isPropertyAccessExpression(call.expression)) return false;
  // `req.json().catch(() => null)` still returns the request body
  if (call.expression.name.text === "catch") {
    const inner = unwrapExpr(call.expression.expression);
    return ts.isCallExpression(inner) && isRequestMethodCall(inner, reqParamName, methods);
  }
  if (!methods.includes(call.expression.name.text)) return false;
  const receiver = call.expression.expression.getText();
  if (reqParamName && receiver === reqParamName) return true;
  return /^(req|request)$/i.test(receiver);
}

function isFormOrSearchParamsGet(
  call: ts.CallExpression,
  formDataVars: Set<string>,
): string | null {
  if (!ts.isPropertyAccessExpression(call.expression)) return null;
  if (call.expression.name.text !== "get") return null;
  const receiver = call.expression.expression.getText();
  const isFormVar = ts.isIdentifier(call.expression.expression) && formDataVars.has(receiver);
  if (!isFormVar && !receiver.includes("searchParams") && !receiver.includes("formData")) {
    return null;
  }
  return getStringLiteral(call.arguments[0]);
}

function isObjectFromEntriesOfClient(
  call: ts.CallExpression,
  rootObjects: Set<string>,
  formDataVars: Set<string>,
  reqParamName: string | null,
): boolean {
  if (getCalleeName(call) !== "Object.fromEntries") return false;
  const arg = call.arguments[0];
  if (!arg) return false;
  const unwrapped = unwrapExpr(arg);
  if (ts.isIdentifier(unwrapped)) {
    return rootObjects.has(unwrapped.text) || formDataVars.has(unwrapped.text);
  }
  if (ts.isCallExpression(unwrapped)) {
    if (isRequestMethodCall(unwrapped, reqParamName, ["formData"])) return true;
    if (
      getCalleeMethodName(unwrapped) === "entries" &&
      ts.isPropertyAccessExpression(unwrapped.expression)
    ) {
      const recv = unwrapExpr(unwrapped.expression.expression);
      if (ts.isIdentifier(recv) && (rootObjects.has(recv.text) || formDataVars.has(recv.text))) {
        return true;
      }
      if (recv.getText().includes("searchParams")) return true;
    }
  }
  return unwrapped.getText().includes("searchParams");
}


function getClientTaintedObjectLiteralKeys(
  obj: ts.ObjectLiteralExpression,
  inputs: ClientInputs,
): { taintedKeys: Set<string>; untaintedKeys: Set<string> } {
  const taintedKeys = new Set<string>();
  const untaintedKeys = new Set<string>();

  for (const prop of obj.properties) {
    if (ts.isSpreadAssignment(prop)) {
      if (getRootObjectName(prop.expression, inputs) || getClientFieldName(prop.expression, inputs)) {
        taintedKeys.add("*");
        untaintedKeys.clear();
      }
      continue;
    }
    let name: string | null = null;
    let valueExpr: ts.Expression | null = null;
    if (ts.isPropertyAssignment(prop)) {
      name = ts.isIdentifier(prop.name)
        ? prop.name.text
        : ts.isStringLiteral(prop.name)
          ? prop.name.text
          : null;
      valueExpr = prop.initializer;
    } else if (ts.isShorthandPropertyAssignment(prop)) {
      name = prop.name.text;
      valueExpr = prop.name;
    }
    if (!name || !valueExpr) continue;

    if (getClientFieldName(valueExpr, inputs) || getRootObjectName(valueExpr, inputs)) {
      taintedKeys.add(name);
      untaintedKeys.delete(name);
    } else {
      untaintedKeys.add(name);
      taintedKeys.delete(name);
    }
  }

  return { taintedKeys, untaintedKeys };
}

function isSchemaParseOfClient(
  call: ts.CallExpression,
  inputs: ClientInputs,
): { isParse: boolean; isSafeParse: boolean; objectLiteralKeys?: Set<string>; untaintedKeys?: Set<string>; unsafeRoot?: boolean } {
  const method = getCalleeMethodName(call);
  if (
    method !== "parse" &&
    method !== "safeParse" &&
    method !== "parseAsync" &&
    method !== "safeParseAsync"
  ) {
    return { isParse: false, isSafeParse: false };
  }
  const arg = call.arguments[0];
  if (!arg) return { isParse: false, isSafeParse: false };
  const unwrapped = unwrapExpr(arg);
  const isSafe = method === "safeParse" || method === "safeParseAsync";

  if (
    (ts.isIdentifier(unwrapped) && inputs.rootObjects.has(unwrapped.text)) ||
    (ts.isCallExpression(unwrapped) &&
      (isRequestMethodCall(unwrapped, inputs.reqParamName, ["json", "formData"]) ||
        isObjectFromEntriesOfClient(
          unwrapped,
          inputs.rootObjects,
          inputs.formDataVars,
          inputs.reqParamName,
        )))
  ) {
    return { isParse: true, isSafeParse: isSafe };
  }

  if (ts.isObjectLiteralExpression(unwrapped)) {
    const { taintedKeys, untaintedKeys } = getClientTaintedObjectLiteralKeys(unwrapped, inputs);
    if (taintedKeys.size > 0) {
      return {
        isParse: true,
        isSafeParse: isSafe,
        objectLiteralKeys: taintedKeys,
        untaintedKeys,
        unsafeRoot: untaintedKeys.size > 0,
      };
    }
  }

  return { isParse: false, isSafeParse: false };
}

function bindDestructuredObject(
  pattern: ts.ObjectBindingPattern,
  varsByName: Map<string, string>,
  rootObjects?: Set<string>,
  isSafeParseResult = false,
  allowedKeys?: Set<string>,
  blockedKeys?: Set<string>,
): void {
  for (const el of pattern.elements) {
    const propName =
      el.propertyName && ts.isIdentifier(el.propertyName)
        ? el.propertyName.text
        : ts.isIdentifier(el.name)
          ? el.name.text
          : null;

    if (ts.isIdentifier(el.name)) {
      if (isSafeParseResult && propName === "data" && rootObjects) {
        rootObjects.add(el.name.text);
      } else if (propName) {
        if (!blockedKeys?.has(propName) && (!allowedKeys || allowedKeys.has("*") || allowedKeys.has(propName))) {
          varsByName.set(el.name.text, propName);
        }
      }
    } else if (ts.isObjectBindingPattern(el.name)) {
      // Nested destructuring: `const { cart: { amount } } = body` or `const { data: { amount } } = safeParse(...)`
      const nestedAllowed = isSafeParseResult && propName === "data" ? allowedKeys : undefined;
      const nestedBlocked = isSafeParseResult && propName === "data" ? blockedKeys : undefined;
      bindDestructuredObject(el.name, varsByName, rootObjects, false, nestedAllowed, nestedBlocked);
    }
  }
}

function bindScopedDestructuredObject(
  pattern: ts.ObjectBindingPattern,
  scopeNode: ts.Node,
  scopedVars: ScopedVar[],
): void {
  for (const el of pattern.elements) {
    const propName =
      el.propertyName && ts.isIdentifier(el.propertyName)
        ? el.propertyName.text
        : ts.isIdentifier(el.name)
          ? el.name.text
          : null;
    if (ts.isIdentifier(el.name) && propName) {
      scopedVars.push({ scopeNode, varName: el.name.text, fieldName: propName });
    } else if (ts.isObjectBindingPattern(el.name)) {
      bindScopedDestructuredObject(el.name, scopeNode, scopedVars);
    }
  }
}

function isInsideNode(node: ts.Node, scopeNode: ts.Node): boolean {
  return node.getStart() >= scopeNode.getStart() && node.getEnd() <= scopeNode.getEnd();
}

export function collectClientInputs(
  fn: ts.FunctionLikeDeclaration,
  isServerAction: boolean,
): ClientInputs {
  const rootObjects = new Set<string>();
  const varsByName = new Map<string, string>();
  const formDataVars = new Set<string>();
  const scopedRoots: ScopedRoot[] = [];
  const scopedVars: ScopedVar[] = [];
  const reqParamName = getRequestParamName(fn, isServerAction);

  if (isServerAction) {
    for (const param of fn.parameters) {
      if (ts.isIdentifier(param.name)) {
        const typeText = param.type?.getText() ?? "";
        if (typeText === "FormData" || /formData/i.test(param.name.text)) {
          formDataVars.add(param.name.text);
        }
        rootObjects.add(param.name.text);
        varsByName.set(param.name.text, param.name.text);
      } else if (ts.isObjectBindingPattern(param.name)) {
        // Handle next-safe-action `async ({ parsedInput }) => ...`
        for (const el of param.name.elements) {
          if (ts.isIdentifier(el.name) && el.name.text === "parsedInput") {
            rootObjects.add("parsedInput");
          } else if (
            el.propertyName &&
            ts.isIdentifier(el.propertyName) &&
            el.propertyName.text === "parsedInput" &&
            ts.isObjectBindingPattern(el.name)
          ) {
            bindDestructuredObject(el.name, varsByName, rootObjects);
          }
        }
        bindDestructuredObject(param.name, varsByName, rootObjects);
      }
    }
  }

  const inputs: ClientInputs = {
    rootObjects,
    varsByName,
    formDataVars,
    reqParamName,
    scopedRoots,
    scopedVars,
  };

  if (!fn.body) return inputs;

  const decls = findAll(fn.body, ts.isVariableDeclaration);
  const assigns = findAll(
    fn.body,
    (node): node is ts.BinaryExpression =>
      ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken,
  );
  const calls = findAll(fn.body, ts.isCallExpression);
  const forOfs = findAll(fn.body, ts.isForOfStatement);

  for (let pass = 0; pass < 3; pass++) {
    for (const decl of decls) {
      if (!decl.initializer) continue;
      const init = unwrapExpr(decl.initializer);

      if (ts.isCallExpression(init) && isRequestMethodCall(init, reqParamName, ["formData"])) {
        if (ts.isIdentifier(decl.name)) {
          formDataVars.add(decl.name.text);
          rootObjects.add(decl.name.text);
        }
        continue;
      }

      if (ts.isCallExpression(init)) {
        const parseInfo = isSchemaParseOfClient(init, inputs);
        const isFromEntries = isObjectFromEntriesOfClient(
          init,
          rootObjects,
          formDataVars,
          reqParamName,
        );
        if (isRequestMethodCall(init, reqParamName, ["json"]) || isFromEntries || parseInfo.isParse) {
          if (ts.isIdentifier(decl.name)) {
            if (!parseInfo.unsafeRoot) {
              rootObjects.add(decl.name.text);
            }
          } else if (ts.isObjectBindingPattern(decl.name)) {
            bindDestructuredObject(
              decl.name,
              varsByName,
              parseInfo.unsafeRoot ? undefined : rootObjects,
              parseInfo.isSafeParse,
              parseInfo.objectLiteralKeys,
              parseInfo.untaintedKeys,
            );
          }
          continue;
        }

        const paramKey = isFormOrSearchParamsGet(init, formDataVars);
        if (paramKey && ts.isIdentifier(decl.name)) {
          varsByName.set(decl.name.text, paramKey);
          continue;
        }

        // `const total = items.reduce((s, i) => s + i.price * i.qty, 0)`
        const reduceField = getClientReduceField(init, inputs);
        if (reduceField && ts.isIdentifier(decl.name)) {
          varsByName.set(decl.name.text, reduceField);
          continue;
        }
      }

      if (ts.isObjectBindingPattern(decl.name)) {
        const sourceRoot = getRootObjectName(init, inputs);
        if (sourceRoot || getClientFieldName(init, inputs)) {
          bindDestructuredObject(decl.name, varsByName, rootObjects);
        }
        continue;
      }

      if (ts.isIdentifier(decl.name)) {
        const field = getClientFieldName(init, inputs);
        if (field) {
          varsByName.set(decl.name.text, field);
        }
      }
    }

    for (const assign of assigns) {
      const rhs = unwrapExpr(assign.right);
      if (!ts.isIdentifier(assign.left)) continue;

      if (ts.isCallExpression(rhs) && isRequestMethodCall(rhs, reqParamName, ["formData"])) {
        formDataVars.add(assign.left.text);
        rootObjects.add(assign.left.text);
      } else if (ts.isCallExpression(rhs)) {
        const parseInfo = isSchemaParseOfClient(rhs, inputs);
        const isFromEntries = isObjectFromEntriesOfClient(
          rhs,
          rootObjects,
          formDataVars,
          reqParamName,
        );
        if (isRequestMethodCall(rhs, reqParamName, ["json"]) || isFromEntries || parseInfo.isParse) {
          if (!parseInfo.unsafeRoot) {
            rootObjects.add(assign.left.text);
          }
        } else {
          const field = getClientFieldName(rhs, inputs);
          if (field) varsByName.set(assign.left.text, field);
        }
      } else {
        const field = getClientFieldName(rhs, inputs);
        if (field) varsByName.set(assign.left.text, field);
      }
    }

    // Scoped iteration callbacks: `body.items.map(item => ...)` and `body.items.reduce((acc, item) => ...)`
    for (const call of calls) {
      const method = getCalleeMethodName(call);
      if (method !== "map" && method !== "flatMap" && method !== "forEach" && method !== "reduce") {
        continue;
      }
      if (!ts.isPropertyAccessExpression(call.expression)) continue;

      const arrayExpr = call.expression.expression;
      const arrayIsClient =
        Boolean(getClientFieldName(arrayExpr, inputs)) ||
        Boolean(getRootObjectName(arrayExpr, inputs));
      if (!arrayIsClient) continue;

      const cb = call.arguments[0];
      if (!cb || (!ts.isArrowFunction(cb) && !ts.isFunctionExpression(cb))) continue;
      const itemParam = method === "reduce" ? cb.parameters[1] : cb.parameters[0];
      if (!itemParam) continue;

      if (ts.isIdentifier(itemParam.name)) {
        if (!scopedRoots.some((s) => s.scopeNode === cb && s.name === itemParam.name.getText())) {
          scopedRoots.push({ scopeNode: cb, name: itemParam.name.text });
        }
      } else if (ts.isObjectBindingPattern(itemParam.name)) {
        bindScopedDestructuredObject(itemParam.name, cb, scopedVars);
      }
    }

    // Scoped `for (const item of items) { ... }`
    for (const forOf of forOfs) {
      const iterIsClient =
        Boolean(getClientFieldName(forOf.expression, inputs)) ||
        Boolean(getRootObjectName(forOf.expression, inputs));
      if (!iterIsClient) continue;

      if (ts.isVariableDeclarationList(forOf.initializer)) {
        const decl = forOf.initializer.declarations[0];
        if (!decl) continue;
        if (ts.isIdentifier(decl.name)) {
          if (!scopedRoots.some((s) => s.scopeNode === forOf.statement && s.name === decl.name.getText())) {
            scopedRoots.push({ scopeNode: forOf.statement, name: decl.name.text });
          }
        } else if (ts.isObjectBindingPattern(decl.name)) {
          bindScopedDestructuredObject(decl.name, forOf.statement, scopedVars);
        }
      }
    }
  }

  return inputs;
}

const REDUCE_PRICE_FIELD_RE =
  /^(?!.*(?:Id|_id)$).*(?:[pP]rice|[aA]mount|[cC]ost|[cC]redits)|^([sS]ub_?)?[tT]otal$/;

function getBindingPropName(el: ts.BindingElement): string {
  if (!el.propertyName) return ts.isIdentifier(el.name) ? el.name.text : el.name.getText();
  if (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)) {
    return el.propertyName.text;
  }
  return el.propertyName.getText();
}

function getClientReduceField(call: ts.CallExpression, inputs: ClientInputs): string | null {
  if (getCalleeMethodName(call) !== "reduce") return null;
  if (!ts.isPropertyAccessExpression(call.expression)) return null;
  const arrayExpr = call.expression.expression;
  const arrayIsClient =
    Boolean(getClientFieldName(arrayExpr, inputs)) || Boolean(getRootObjectName(arrayExpr, inputs));
  if (!arrayIsClient) return null;

  const cb = call.arguments[0];
  if (!cb || (!ts.isArrowFunction(cb) && !ts.isFunctionExpression(cb))) return null;
  const item = cb.parameters[1]?.name;
  if (!item) return null;

  if (ts.isObjectBindingPattern(item)) {
    const destructuresPrice = item.elements.some((el) =>
      REDUCE_PRICE_FIELD_RE.test(getBindingPropName(el)),
    );
    return destructuresPrice ? "amount" : null;
  }

  if (!ts.isIdentifier(item)) return null;
  const itemName = item.text;

  const readsClientPriceProp = findAll(cb.body, ts.isPropertyAccessExpression).some((p) => {
    if (!REDUCE_PRICE_FIELD_RE.test(p.name.text)) return false;
    let base: ts.Expression = unwrapExpr(p.expression);
    while (ts.isPropertyAccessExpression(base)) {
      base = unwrapExpr(base.expression);
    }
    return ts.isIdentifier(base) && base.text === itemName;
  });
  if (readsClientPriceProp) return "amount";

  const readsClientPriceElem = findAll(cb.body, ts.isElementAccessExpression).some((p) => {
    const base = unwrapExpr(p.expression);
    const key = getStringLiteral(p.argumentExpression);
    return ts.isIdentifier(base) && base.text === itemName && Boolean(key && REDUCE_PRICE_FIELD_RE.test(key));
  });
  if (readsClientPriceElem) return "amount";

  const destructuresPriceFromItem = findAll(cb.body, ts.isVariableDeclaration).some((d) => {
    if (!ts.isObjectBindingPattern(d.name) || !d.initializer) return false;
    const init = unwrapExpr(d.initializer);
    if (!ts.isIdentifier(init) || init.text !== itemName) return false;
    return d.name.elements.some((el) => REDUCE_PRICE_FIELD_RE.test(getBindingPropName(el)));
  });
  return destructuresPriceFromItem ? "amount" : null;
}

function isRootObjectAt(name: string, atNode: ts.Node, inputs: ClientInputs): boolean {
  if (inputs.rootObjects.has(name)) return true;
  return inputs.scopedRoots.some((s) => s.name === name && isInsideNode(atNode, s.scopeNode));
}

function lookupVarFieldAt(name: string, atNode: ts.Node, inputs: ClientInputs): string | null {
  for (const sv of inputs.scopedVars) {
    if (sv.varName === name && isInsideNode(atNode, sv.scopeNode)) {
      return sv.fieldName;
    }
  }
  return inputs.varsByName.get(name) ?? null;
}

export function getRootObjectName(expr: ts.Expression, inputs: ClientInputs): string | null {
  const unwrapped = unwrapExpr(expr);
  if (ts.isIdentifier(unwrapped) && isRootObjectAt(unwrapped.text, unwrapped, inputs)) {
    return unwrapped.text;
  }
  if (ts.isCallExpression(unwrapped) && isRequestMethodCall(unwrapped, inputs.reqParamName, ["json"])) {
    return "__req_json__";
  }
  if (
    ts.isPropertyAccessExpression(unwrapped) &&
    unwrapped.name.text === "data" &&
    ts.isIdentifier(unwrapped.expression) &&
    isRootObjectAt(unwrapped.expression.text, unwrapped.expression, inputs)
  ) {
    return unwrapped.expression.text;
  }
  return null;
}

export const QUANTITY_FIELD_RE = /^(quantity|qty|seats?|count|units?|items)$/i;

/**
 * Iterative taint check: returns the client field name if `expr` flows directly from client input.
 * Safe against deep expressions (no recursion) and exempts server-side map lookups like `PLANS[body.plan]`.
 * Prefers non-quantity fields over quantity fields so `quantity * body.price` still reports `"price"`.
 */
export function getClientFieldName(expr: ts.Expression, inputs: ClientInputs): string | null {
  const stack: ts.Expression[] = [expr];
  let quantity: string | null = null;

  while (stack.length > 0) {
    const unwrapped = unwrapExpr(stack.pop()!);

    if (ts.isElementAccessExpression(unwrapped)) {
      // Bracket access on a client root object (`body["amount"]`) IS client input.
      if (getRootObjectName(unwrapped.expression, inputs)) {
        const key = getStringLiteral(unwrapped.argumentExpression);
        if (key) {
          if (!QUANTITY_FIELD_RE.test(key)) return key;
          quantity ??= key;
        }
      }
      // Server-side map lookup (`PLANS[body.plan]`) is safe.
      continue;
    }

    if (ts.isIdentifier(unwrapped)) {
      const field = lookupVarFieldAt(unwrapped.text, unwrapped, inputs);
      if (field) {
        if (!QUANTITY_FIELD_RE.test(field)) return field;
        quantity ??= field;
      }
      continue;
    }

    if (ts.isPropertyAccessExpression(unwrapped)) {
      // Walk nested property chains like `body.cart.amount` or `(await req.json()).amount`.
      let base: ts.Expression = unwrapped.expression;
      let hitSafeMap = false;
      while (ts.isPropertyAccessExpression(base)) {
        base = base.expression;
      }
      base = unwrapExpr(base);

      if (ts.isElementAccessExpression(base)) {
        if (!getRootObjectName(base.expression, inputs)) {
          hitSafeMap = true;
        }
      }

      if (!hitSafeMap) {
        if (
          getRootObjectName(base, inputs) ||
          (ts.isIdentifier(base) && lookupVarFieldAt(base.text, base, inputs))
        ) {
          if (!QUANTITY_FIELD_RE.test(unwrapped.name.text)) return unwrapped.name.text;
          quantity ??= unwrapped.name.text;
        }
      }
      continue;
    }

    if (ts.isPrefixUnaryExpression(unwrapped)) {
      if (
        unwrapped.operator === ts.SyntaxKind.PlusToken ||
        unwrapped.operator === ts.SyntaxKind.MinusToken
      ) {
        stack.push(unwrapped.operand);
      }
      continue;
    }

    if (ts.isConditionalExpression(unwrapped)) {
      stack.push(unwrapped.whenFalse, unwrapped.whenTrue);
      continue;
    }

    if (ts.isCallExpression(unwrapped)) {
      const paramKey = isFormOrSearchParamsGet(unwrapped, inputs.formDataVars);
      if (paramKey) {
        if (!QUANTITY_FIELD_RE.test(paramKey)) return paramKey;
        quantity ??= paramKey;
        continue;
      }

      const reduceField = getClientReduceField(unwrapped, inputs);
      if (reduceField) return reduceField;

      const method = getCalleeMethodName(unwrapped);
      if (
        method === "Number" ||
        method === "String" ||
        method === "parseInt" ||
        method === "parseFloat" ||
        method === "round" ||
        method === "floor" ||
        method === "ceil" ||
        method === "abs" ||
        method === "trunc" ||
        method === "max" ||
        method === "min"
      ) {
        for (let i = unwrapped.arguments.length - 1; i >= 0; i--) {
          stack.push(unwrapped.arguments[i]!);
        }
      }
      continue;
    }

    if (ts.isBinaryExpression(unwrapped)) {
      const op = unwrapped.operatorToken.kind;
      if (
        op === ts.SyntaxKind.AsteriskToken ||
        op === ts.SyntaxKind.PlusToken ||
        op === ts.SyntaxKind.MinusToken ||
        op === ts.SyntaxKind.SlashToken ||
        op === ts.SyntaxKind.QuestionQuestionToken ||
        op === ts.SyntaxKind.BarBarToken
      ) {
        stack.push(unwrapped.right, unwrapped.left);
      }
    }
  }

  return quantity;
}

export function findObjectPropertyAssignments(
  root: ts.Node,
): { name: string; value: ts.Expression; node: ts.ObjectLiteralElementLike }[] {
  const results: { name: string; value: ts.Expression; node: ts.ObjectLiteralElementLike }[] = [];

  walk(root, (node) => {
    if (ts.isPropertyAssignment(node)) {
      const name = ts.isIdentifier(node.name)
        ? node.name.text
        : ts.isStringLiteral(node.name)
          ? node.name.text
          : null;
      if (name) {
        results.push({ name, value: node.initializer, node });
      }
    } else if (ts.isShorthandPropertyAssignment(node)) {
      results.push({ name: node.name.text, value: node.name, node });
    }
  });

  return results;
}

// Match user/profile/account style words at the end of the table or collection name so `user_profiles` matches and `user_posts` does not
const USER_ACCOUNT_TABLE_SUFFIX_RE =
  /(?:^|[^a-z])(users?|profiles?|accounts?|members?|memberships?|customers?|subscriptions?|entitlements?|billing|workspaces?|teams?|orgs?|organizations?|tenants?)$/i;

export function isUserAccountTableName(name: string, isIdentifier = false): boolean {
  const cleaned = isIdentifier ? name.replace(/(?:DocRef|Ref|Doc)$/, "") : name;
  const normalized = cleaned.replace(/([a-z])([A-Z])/g, "$1_$2");
  return USER_ACCOUNT_TABLE_SUFFIX_RE.test(normalized);
}

const ADMIN_BOOL_FLAG_RE = /^is_?admin$/i;

export function hasAdminAuthorization(handler: DiscoveredHandler, inputs: ClientInputs): boolean {
  for (const wrapper of handler.wrapperCalls) {
    const name = getCalleeName(wrapper) ?? "";
    if (/admin/i.test(name)) return true;
  }

  if (!handler.node.body) return false;

  for (const call of findAll(handler.node.body, ts.isCallExpression)) {
    const method = getCalleeMethodName(call) ?? "";
    if (/^(requireAdmin|assertAdmin|verifyAdmin|checkAdmin|isAdmin)$/i.test(method)) {
      return true;
    }
  }

  // Only accept admin role/flag checks when the checked expression is server-derived (NOT client input!).
  for (const ifStmt of findAll(handler.node.body, ts.isIfStatement)) {
    const comparisons = findAll(
      ifStmt.expression,
      (n): n is ts.BinaryExpression =>
        ts.isBinaryExpression(n) &&
        (n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
          n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
          n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ||
          n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken),
    );
    for (const cmp of comparisons) {
      const leftText = cmp.left.getText();
      const rightText = cmp.right.getText();
      const checksAdminLit = /["']admin["']/i.test(leftText) || /["']admin["']/i.test(rightText);
      if (!checksAdminLit) continue;

      const roleExpr = /["']admin["']/i.test(leftText) ? cmp.right : cmp.left;
      if (/\b(role|isAdmin)\b/i.test(roleExpr.getText()) && !getClientFieldName(roleExpr, inputs)) {
        return true;
      }
    }

    if (statementAlwaysExits(ifStmt.thenStatement)) {
      const hasServerAdminProp = findAll(ifStmt.expression, ts.isPropertyAccessExpression).some(
        (prop) => ADMIN_BOOL_FLAG_RE.test(prop.name.text) && !getClientFieldName(prop, inputs),
      );
      if (hasServerAdminProp) return true;

      const hasServerAdminIdent = findAll(ifStmt.expression, ts.isIdentifier).some(
        (id) =>
          ADMIN_BOOL_FLAG_RE.test(id.text) &&
          !(ts.isPropertyAccessExpression(id.parent) && id.parent.name === id) &&
          !getClientFieldName(id, inputs),
      );
      if (hasServerAdminIdent) return true;
    }
  }

  return false;
}
