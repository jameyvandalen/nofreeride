import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  findDirectDeclarationInFile,
  findNamedDeclarationInFile,
  getCalleeMethodName,
  getCalleeName,
  getCalledLocalSymbols,
  getCalledUnits,
  getLocalImportBindings,
  getStringLiteral,
  type ProjectIndex,
  resolveExportedDeclaration,
} from "../../core/ast.js";
import type { ParsedSourceFile } from "../../core/runner.js";
import type { RouteInventoryItem } from "../../core/types.js";
import {
  type ClientInputs,
  collectClientInputs,
  findObjectPropertyAssignments,
  getClientFieldName,
  getHandlerFunctions,
  unwrapExpr,
} from "../billing/helpers.js";
import { hasEffectiveConstructEvent, statementAlwaysExits } from "../stripe/helpers.js";

const LEGACY_VERCEL_AI_FUNCTIONS = new Set([
  "generateText",
  "streamText",
  "generateObject",
  "streamObject",
  "embed",
  "embedMany",
]);

const STRICT_VERCEL_AI_FUNCTIONS = new Set([
  "generateImage",
  "experimental_generateImage",
  "generateSpeech",
  "experimental_generateSpeech",
]);

const PAID_FETCH_HOSTS: { pattern: RegExp; provider: string }[] = [
  { pattern: /api\.openai\.com/i, provider: "OpenAI" },
  { pattern: /api\.anthropic\.com/i, provider: "Anthropic" },
  { pattern: /api\.resend\.com/i, provider: "Resend" },
  { pattern: /generativelanguage\.googleapis\.com/i, provider: "Gemini" },
  { pattern: /api\.deepseek\.com/i, provider: "DeepSeek" },
  { pattern: /openrouter\.ai\/api/i, provider: "OpenRouter" },
];

const DB_ORM_RECEIVER_RE = /^(prisma|prismadb|db|drizzle|supabase|mongoose|knex|sequelize)\./i;

export interface PaidApiCall {
  call: ts.CallExpression;
  provider: string;
}

function getImportedPackages(sourceFile: ts.SourceFile): Set<string> {
  const pkgs = new Set<string>();
  for (const stmt of sourceFile.statements) {
    if (!ts.isImportDeclaration(stmt)) continue;
    const mod = getStringLiteral(stmt.moduleSpecifier);
    if (mod) pkgs.add(mod);
  }
  return pkgs;
}

function getVercelAiBindings(sourceFile: ts.SourceFile): {
  directNames: Set<string>;
  namespaces: Set<string>;
} {
  const directNames = new Set<string>();
  const namespaces = new Set<string>();

  for (const stmt of sourceFile.statements) {
    if (!ts.isImportDeclaration(stmt) || !stmt.importClause) continue;
    const mod = getStringLiteral(stmt.moduleSpecifier);
    if (mod !== "ai") continue;

    const named = stmt.importClause.namedBindings;
    if (named && ts.isNamedImports(named)) {
      for (const el of named.elements) {
        const importedName = el.propertyName ? el.propertyName.text : el.name.text;
        if (
          LEGACY_VERCEL_AI_FUNCTIONS.has(importedName) ||
          STRICT_VERCEL_AI_FUNCTIONS.has(importedName)
        ) {
          directNames.add(el.name.text);
        }
      }
    } else if (named && ts.isNamespaceImport(named)) {
      namespaces.add(named.name.text);
    }
  }

  return { directNames, namespaces };
}

function getLocallyDefinedFunctionNames(sourceFile: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  for (const fn of findAll(sourceFile, ts.isFunctionDeclaration)) {
    if (fn.name) names.add(fn.name.text);
  }
  for (const decl of findAll(sourceFile, ts.isVariableDeclaration)) {
    if (
      ts.isIdentifier(decl.name) &&
      decl.initializer &&
      (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
    ) {
      names.add(decl.name.text);
    }
  }
  return names;
}

export function detectPaidApiCalls(root: ts.Node, sourceFile: ts.SourceFile): PaidApiCall[] {
  const pkgs = getImportedPackages(sourceFile);
  const hasDynamicAiImport = findAll(sourceFile, ts.isCallExpression).some(
    (c) => c.expression.kind === ts.SyntaxKind.ImportKeyword && getStringLiteral(c.arguments[0]) === "ai",
  );
  const hasVercelAi =
    pkgs.has("ai") || hasDynamicAiImport || [...pkgs].some((p) => p.startsWith("@ai-sdk/"));
  const vercelAi = getVercelAiBindings(sourceFile);
  const localFnNames = getLocallyDefinedFunctionNames(sourceFile);
  const hasAnthropicImport = pkgs.has("@anthropic-ai/sdk");
  const results: PaidApiCall[] = [];

  for (const call of findAll(root, ts.isCallExpression)) {
    const fullName = getCalleeName(call);
    const method = getCalleeMethodName(call);

    const isDirectOrNamespaceAiCall =
      (ts.isIdentifier(call.expression) && vercelAi.directNames.has(call.expression.text)) ||
      (ts.isPropertyAccessExpression(call.expression) &&
        ts.isIdentifier(call.expression.expression) &&
        vercelAi.namespaces.has(call.expression.expression.text) &&
        (LEGACY_VERCEL_AI_FUNCTIONS.has(call.expression.name.text) ||
          STRICT_VERCEL_AI_FUNCTIONS.has(call.expression.name.text)));

    // Keep legacy matching for the original 6 functions (wrappers, dynamic import, re-exports) while skipping same-file functions like local `embed()`.
    const isLegacyAiCall =
      hasVercelAi &&
      method !== null &&
      LEGACY_VERCEL_AI_FUNCTIONS.has(method) &&
      !localFnNames.has(method);

    if (isDirectOrNamespaceAiCall || isLegacyAiCall) {
      results.push({ call, provider: "Vercel AI SDK" });
      continue;
    }

    if (fullName && !DB_ORM_RECEIVER_RE.test(fullName)) {
      if (
        fullName.endsWith("chat.completions.create") ||
        fullName.endsWith("responses.create") ||
        fullName.endsWith("images.generate") ||
        fullName.endsWith("audio.speech.create") ||
        fullName.endsWith("embeddings.create")
      ) {
        results.push({ call, provider: "OpenAI" });
        continue;
      }

      if (
        (fullName.endsWith("messages.create") || fullName.endsWith("messages.stream")) &&
        (hasAnthropicImport || /\b(anthropic|claude)\b/i.test(fullName))
      ) {
        results.push({ call, provider: "Anthropic" });
        continue;
      }

      if (fullName.endsWith("emails.send") || fullName.endsWith("batch.send")) {
        results.push({ call, provider: "Resend" });
        continue;
      }
    }

    if (method === "fetch" && call.arguments[0]) {
      const urlText = call.arguments[0].getText();
      for (const host of PAID_FETCH_HOSTS) {
        if (host.pattern.test(urlText)) {
          results.push({ call, provider: host.provider });
          break;
        }
      }
    }
  }

  return results;
}

// `send("team@app.test", message)`, where the helper's `to` is a parameter and every caller here passes a fixed address.
function sendsOnlyToFixedArgument(helperCalls: PaidApiCall[], decl: ts.Node, name: string, root: ts.Node): boolean {
  if (!ts.isFunctionDeclaration(decl) && !ts.isArrowFunction(decl) && !ts.isFunctionExpression(decl)) return false;
  return helperCalls.every(({ call, provider }) => {
    if (provider !== "Resend" || !call.arguments[0]) return false;
    const payload = unwrapExpr(call.arguments[0]);
    if (!ts.isObjectLiteralExpression(payload)) return false;
    const to = findObjectPropertyAssignments(payload).find((p) => p.name === "to");
    const toExpr = to && unwrapExpr(to.value);
    if (!toExpr || !ts.isIdentifier(toExpr)) return false;
    const index = decl.parameters.findIndex((p) => ts.isIdentifier(p.name) && p.name.text === toExpr.text);
    if (index < 0) return false;
    return findAll(root, ts.isCallExpression)
      .filter((c) => ts.isIdentifier(c.expression) && c.expression.text === name)
      .every((c) => {
        const arg = c.arguments[index] && unwrapExpr(c.arguments[index]!);
        return Boolean(arg && (ts.isStringLiteralLike(arg) || /^process\.env\.\w+$/.test(arg.getText())));
      });
  });
}

export function detectPaidApiCallsWithOneHop(
  root: ts.Node,
  parsed: ParsedSourceFile,
  project: ProjectIndex,
): { directCalls: PaidApiCall[]; viaHelperCalls: { call: ts.CallExpression; provider: string }[] } {
  const directCalls = detectPaidApiCalls(root, parsed.sourceFile);
  const viaHelperCalls: { call: ts.CallExpression; provider: string }[] = [];

  if (directCalls.length === 0) {
    for (const sym of getCalledLocalSymbols(root, parsed, project)) {
      const resolved = resolveExportedDeclaration(sym.target, sym.importedName, project);
      if (!resolved) continue;
      const helperCalls = detectPaidApiCalls(resolved.node, resolved.file.sourceFile);
      if (helperCalls.length > 0) {
        const callInRoute = findAll(root, ts.isCallExpression).find((c) => {
          const m = getCalleeMethodName(c);
          return m === sym.importedName || getCalleeName(c)?.includes(sym.importedName);
        });
        viaHelperCalls.push({
          call: callInRoute ?? helperCalls[0]!.call,
          provider: helperCalls[0]!.provider,
        });
      }
    }

    // Also resolve one hop same file helpers (skipping self-recursion and fixed-recipient contact helpers).
    const seenSameFile = new Set<string>();
    for (const call of findAll(root, ts.isCallExpression)) {
      if (!ts.isIdentifier(call.expression)) continue;
      const name = call.expression.text;
      if (seenSameFile.has(name)) continue;
      seenSameFile.add(name);

      const decl = findDirectDeclarationInFile(parsed.sourceFile, name);
      if (!decl) continue;
      if (decl.getStart() <= root.getStart() && decl.getEnd() >= root.getEnd()) continue;

      const helperCalls = detectPaidApiCalls(decl, parsed.sourceFile);
      if (helperCalls.length === 0) continue;

      if (
        (ts.isFunctionDeclaration(decl) ||
          ts.isArrowFunction(decl) ||
          ts.isFunctionExpression(decl)) &&
        isFixedRecipientContactForm(helperCalls, decl, true)
      ) {
        continue;
      }

      if (sendsOnlyToFixedArgument(helperCalls, decl, name, root)) continue;

      viaHelperCalls.push({
        call,
        provider: helperCalls[0]!.provider,
      });
    }
  }

  return { directCalls, viaHelperCalls };
}

export function collectPaidRouteInventory(
  files: ParsedSourceFile[],
  project?: ProjectIndex,
): RouteInventoryItem[] {
  const idx = project ?? createProjectIndex(files);
  const inventory: RouteInventoryItem[] = [];

  for (const parsed of files) {
    const handlers = getHandlerFunctions(parsed, idx);
    if (handlers.length === 0) continue;

    const providers = new Set<string>();
    for (const handler of handlers) {
      if (!handler.node.body) continue;
      const { directCalls, viaHelperCalls } = detectPaidApiCallsWithOneHop(
        handler.node.body,
        handler.ownerFile,
        idx,
      );
      for (const p of [...directCalls, ...viaHelperCalls]) {
        providers.add(p.provider);
      }
    }

    if (providers.size > 0) {
      inventory.push({ file: parsed.file, providers: [...providers] });
    }
  }

  return inventory;
}

function usesBareSupabaseGetSession(root: ts.Node): boolean {
  return findAll(root, ts.isCallExpression).some((call) => {
    const name = getCalleeName(call);
    return Boolean(name && /supabase.*\.auth\.getSession$/i.test(name));
  });
}

function usesUnverifiedDecodeJwt(root: ts.Node): boolean {
  const calls = findAll(root, ts.isCallExpression);
  const hasDecode = calls.some((c) => getCalleeMethodName(c) === "decodeJwt");
  if (!hasDecode) return false;
  return !calls.some((c) => getCalleeMethodName(c) === "jwtVerify");
}

function isWithinSameFunctionScope(node: ts.Node, scopeRoot: ts.Node): boolean {
  let current: ts.Node | undefined = node.parent;
  while (current && current !== scopeRoot) {
    if (ts.isFunctionLike(current)) return false;
    current = current.parent;
  }
  return current === scopeRoot;
}

function isNullishOrFalseReturn(ret: ts.ReturnStatement): boolean {
  if (!ret.expression) return true;
  const expr = unwrapExpr(ret.expression);
  return (
    expr.kind === ts.SyntaxKind.NullKeyword ||
    expr.kind === ts.SyntaxKind.FalseKeyword ||
    (ts.isIdentifier(expr) && expr.text === "undefined")
  );
}

function hasNullableReturnBefore(root: ts.Node, call: ts.CallExpression): boolean {
  return findAll(root, ts.isReturnStatement).some(
    (ret) =>
      isWithinSameFunctionScope(ret, root) &&
      ret.getStart() < call.getStart() &&
      isNullishOrFalseReturn(ret),
  );
}

function hasNonNullReturn(root: ts.Node): boolean {
  if (ts.isArrowFunction(root) && !ts.isBlock(root.body)) return true;
  return findAll(root, ts.isReturnStatement).some(
    (ret) => isWithinSameFunctionScope(ret, root) && !isNullishOrFalseReturn(ret),
  );
}

function catchBlockRejects(block: ts.Block): boolean {
  for (const stmt of findAll(block, ts.isThrowStatement)) {
    if (isWithinSameFunctionScope(stmt, block)) return true;
  }
  for (const call of findAll(block, ts.isCallExpression)) {
    if (!isWithinSameFunctionScope(call, block)) continue;
    const method = getCalleeMethodName(call);
    if (method === "redirect" || method === "unauthorized") return true;
  }
  for (const ret of findAll(block, ts.isReturnStatement)) {
    if (!isWithinSameFunctionScope(ret, block) || !ret.expression) continue;
    if (isNullishOrFalseReturn(ret)) continue;
    if (exprRejectsUnauthorized(ret.expression)) return true;
    const nums = findAll(ret.expression, ts.isNumericLiteral);
    if (nums.some((n) => n.text === "403")) return true;
    if (/\bforbidden\b/i.test(ret.expression.getText())) return true;
  }
  return false;
}

function isSwallowedInTryCatch(call: ts.CallExpression, root: ts.Node): boolean {
  let current: ts.Node | undefined = call.parent;
  while (current && current !== root) {
    if (ts.isFunctionLike(current)) return false;
    if (ts.isTryStatement(current) && current.catchClause) {
      const inTry =
        call.getStart() >= current.tryBlock.getStart() &&
        call.getEnd() <= current.tryBlock.getEnd();
      if (inTry && !catchBlockRejects(current.catchClause.block)) {
        return true;
      }
    }
    current = current.parent;
  }
  return false;
}

const ASSERTING_AUTH_METHODS = new Set([
  "protect",
  "verifyIdToken",
  "requireAuth",
  "requireUser",
  "requireSession",
  "requireAdmin",
  "assertAuth",
  "assertUser",
  "verifySession",
  "verifyJwt",
  "verifyToken",
  "verifySignature",
  "timingSafeEqual",
]);

const RESULT_AUTH_METHODS = new Set([
  "getUser",
  "getClaims",
  "auth",
  "getAuth",
  "currentUser",
  "getServerSession",
  "getToken",
  "validateRequest",
  "getAuthenticatedUser",
]);

const KNOWN_AUTH_WRAPPERS_RE =
  /^(withAuth|withApiAuth|withAdmin|withUser|withSession|requireAuth|authActionClient)$/i;

const UNKNOWN_AUTH_HINT_RE =
  /(auth|session|guard|protect|verify|ensureUser|checkUser|\brequire(?:Member|Account|Viewer)\b)/i;

// Narrow getter names that only count as auth hints when the caller guards their return value.
export const GUARDED_CURRENT_AUTH_HINT_RE = /^getCurrent(User|Member|Account|Viewer)$/i;

export function extractBoundIdentifiers(nameNode: ts.BindingName): string[] {
  const names: string[] = [];
  if (ts.isIdentifier(nameNode)) {
    names.push(nameNode.text);
  } else if (ts.isObjectBindingPattern(nameNode) || ts.isArrayBindingPattern(nameNode)) {
    for (const el of nameNode.elements) {
      if (ts.isBindingElement(el)) {
        names.push(...extractBoundIdentifiers(el.name));
      }
    }
  }
  return names;
}

function isCallDirectlyInsideExitingIf(call: ts.CallExpression): boolean {
  let current: ts.Node | undefined = call.parent;
  while (current) {
    if (ts.isIfStatement(current)) {
      const inCond =
        call.getStart() >= current.expression.getStart() &&
        call.getEnd() <= current.expression.getEnd();
      if (inCond && statementAlwaysExits(current.thenStatement)) {
        return true;
      }
      return false;
    }
    if (ts.isBlock(current) || ts.isFunctionLike(current)) return false;
    current = current.parent;
  }
  return false;
}

/**
 * Traces the variable(s) receiving an auth call result, supporting:
 * - `const { data: { user } } = await getUser()`
 * - `const user = (await getUser()).data.user`
 * - `let user; user = await currentUser()`
 * - `const [bot, session] = await Promise.all([..., auth()])`
 */
export function getAssignedAuthVars(call: ts.CallExpression): { vars: string[]; isReturned: boolean } {
  let current: ts.Node = call;
  while (
    current.parent &&
    (ts.isAwaitExpression(current.parent) ||
      ts.isParenthesizedExpression(current.parent) ||
      ts.isAsExpression(current.parent) ||
      ts.isNonNullExpression(current.parent) ||
      ts.isPropertyAccessExpression(current.parent) ||
      ts.isElementAccessExpression(current.parent) ||
      ts.isArrayLiteralExpression(current.parent) ||
      (ts.isBinaryExpression(current.parent) &&
        (current.parent.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
          current.parent.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
        current.parent.left === current) ||
      (ts.isCallExpression(current.parent) && getCalleeName(current.parent) === "Promise.all"))
  ) {
    current = current.parent;
  }

  if (current.parent && ts.isVariableDeclaration(current.parent)) {
    return { vars: extractBoundIdentifiers(current.parent.name), isReturned: false };
  }

  if (
    current.parent &&
    ts.isBinaryExpression(current.parent) &&
    current.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
    current.parent.right === current &&
    ts.isIdentifier(current.parent.left)
  ) {
    return { vars: [current.parent.left.text], isReturned: false };
  }

  if (
    current.parent &&
    (ts.isReturnStatement(current.parent) ||
      (ts.isArrowFunction(current.parent) && current.parent.body === current))
  ) {
    return { vars: [], isReturned: true };
  }

  return { vars: [], isReturned: false };
}

function expandAuthVarAliases(root: ts.Node, seedVars: string[]): Set<string> {
  const vars = new Set(seedVars);
  if (vars.size === 0) return vars;

  // Propagate aliases like `const session = await auth(); const user = session?.user;`
  const decls = findAll(root, ts.isVariableDeclaration);
  for (let pass = 0; pass < 2; pass++) {
    for (const decl of decls) {
      if (!decl.initializer) continue;
      const initText = decl.initializer.getText();
      const derivesFromAuth = [...vars].some((v) => new RegExp(`\\b${v}\\b`).test(initText));
      if (!derivesFromAuth) continue;
      for (const bound of extractBoundIdentifiers(decl.name)) {
        vars.add(bound);
      }
    }
  }

  return vars;
}

function hasGuardOnAuthVars(root: ts.Node, seedVars: string[]): boolean {
  const authVars = expandAuthVarAliases(root, seedVars);
  if (authVars.size === 0) return false;

  for (const ifStmt of findAll(root, ts.isIfStatement)) {
    const condText = ifStmt.expression.getText();
    const mentionsVar = [...authVars].some((v) => new RegExp(`\\b${v}\\b`).test(condText));
    if (!mentionsVar) continue;
    const thenText = ifStmt.thenStatement.getText();
    if (/\b(return|throw|redirect)\b/.test(thenText) || statementAlwaysExits(ifStmt.thenStatement)) {
      return true;
    }
  }
  return false;
}

function returnsAuthVar(root: ts.Node, seedVars: string[]): boolean {
  const vars = expandAuthVarAliases(root, seedVars);
  if (vars.size === 0) return false;

  return findAll(root, ts.isReturnStatement).some((ret) => {
    if (!ret.expression) return false;
    return findAll(ret.expression, ts.isIdentifier).some((id) => {
      if (!vars.has(id.text)) return false;
      if (ts.isPropertyAccessExpression(id.parent) && id.parent.name === id) return false;
      if (ts.isPropertyAssignment(id.parent) && id.parent.name === id) return false;
      return true;
    });
  });
}

function isWebhookVerifyCall(
  call: ts.CallExpression,
  root: ts.Node,
  sourceFile: ts.SourceFile,
): boolean {
  const method = getCalleeMethodName(call) ?? "";
  if (method !== "verify") return false;
  const fullName = getCalleeName(call) ?? "";
  if (/(webhook|svix|hmac|sig)/i.test(fullName)) return true;

  if (!ts.isPropertyAccessExpression(call.expression)) return false;
  const receiver = unwrapExpr(call.expression.expression);
  if (ts.isNewExpression(receiver) && /\b(Webhook|Svix)\b/.test(receiver.expression.getText())) {
    return true;
  }
  if (ts.isIdentifier(receiver)) {
    const varName = receiver.text;
    const isNewWebhookDecl = (decl: ts.VariableDeclaration): boolean => {
      if (!ts.isIdentifier(decl.name) || decl.name.text !== varName || !decl.initializer) {
        return false;
      }
      const init = unwrapExpr(decl.initializer);
      return ts.isNewExpression(init) && /\b(Webhook|Svix)\b/.test(init.expression.getText());
    };
    if (findAll(root, ts.isVariableDeclaration).some(isNewWebhookDecl)) return true;
    for (const stmt of sourceFile.statements) {
      if (ts.isVariableStatement(stmt) && stmt.declarationList.declarations.some(isNewWebhookDecl)) {
        return true;
      }
    }
  }
  return false;
}

const SECRET_ENV_TOKENS = new Set(["SECRET", "KEY", "TOKEN", "PASSWORD"]);
const PUBLIC_ENV_TOKENS = new Set(["PUBLIC", "PUBLISHABLE", "ANON"]);
const SPOOFABLE_HEADERS = new Set(["origin", "referer", "host", "user-agent"]);

function isSecretEnvName(name: string): boolean {
  const parts = name.toUpperCase().split("_").filter(Boolean);
  if (parts.some((p) => PUBLIC_ENV_TOKENS.has(p))) return false;
  return parts.some((p) => SECRET_ENV_TOKENS.has(p));
}

function isSpoofableHeaderName(headerName: string): boolean {
  const lower = headerName.trim().toLowerCase();
  return SPOOFABLE_HEADERS.has(lower) || lower.startsWith("x-forwarded-");
}

function getProcessEnvName(node: ts.Node): string | null {
  if (ts.isPropertyAccessExpression(node) && node.expression.getText() === "process.env") {
    return node.name.text;
  }
  if (ts.isElementAccessExpression(node) && node.expression.getText() === "process.env") {
    return getStringLiteral(node.argumentExpression);
  }
  return null;
}

function hasIdentifierInSet(node: ts.Node, names: Set<string>): boolean {
  if (names.size === 0) return false;
  return findAll(node, ts.isIdentifier).some((id) => {
    if (!names.has(id.text)) return false;
    if (ts.isPropertyAccessExpression(id.parent) && id.parent.name === id) return false;
    if (ts.isPropertyAssignment(id.parent) && id.parent.name === id) return false;
    return true;
  });
}

function exprUsesSecretEnv(node: ts.Node, secretVars: Set<string>): boolean {
  for (const prop of findAll(node, ts.isPropertyAccessExpression)) {
    const envName = getProcessEnvName(prop);
    if (envName && isSecretEnvName(envName)) return true;
  }
  for (const elem of findAll(node, ts.isElementAccessExpression)) {
    const envName = getProcessEnvName(elem);
    if (envName && isSecretEnvName(envName)) return true;
  }
  return hasIdentifierInSet(node, secretVars);
}

function collectSecretEnvVars(root: ts.Node, sourceFile: ts.SourceFile): Set<string> {
  const secretVars = new Set<string>();
  const decls: ts.VariableDeclaration[] = [];

  for (const stmt of sourceFile.statements) {
    if (ts.isVariableStatement(stmt)) {
      decls.push(...stmt.declarationList.declarations);
    }
  }
  decls.push(...findAll(root, ts.isVariableDeclaration));

  for (let pass = 0; pass < 2; pass++) {
    for (const decl of decls) {
      if (!decl.initializer) continue;
      if (
        ts.isObjectBindingPattern(decl.name) &&
        unwrapExpr(decl.initializer).getText() === "process.env"
      ) {
        for (const el of decl.name.elements) {
          if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue;
          const propName =
            el.propertyName && ts.isIdentifier(el.propertyName)
              ? el.propertyName.text
              : el.name.text;
          if (isSecretEnvName(propName)) {
            secretVars.add(el.name.text);
          }
        }
        continue;
      }
      if (exprUsesSecretEnv(decl.initializer, secretVars)) {
        for (const bound of extractBoundIdentifiers(decl.name)) {
          secretVars.add(bound);
        }
      }
    }
  }

  return secretVars;
}

function isHeadersObjectExpr(expr: ts.Expression, headerObjVars: Set<string>): boolean {
  const u = unwrapExpr(expr);
  if (ts.isCallExpression(u) && getCalleeMethodName(u) === "headers") {
    return true;
  }
  if (ts.isPropertyAccessExpression(u) && u.name.text === "headers") {
    return true;
  }
  if (ts.isIdentifier(u) && headerObjVars.has(u.text)) {
    return true;
  }
  return false;
}

function isDirectInboundHeaderRead(call: ts.CallExpression, headerObjVars: Set<string>): boolean {
  if (!ts.isPropertyAccessExpression(call.expression) || call.expression.name.text !== "get") {
    return false;
  }
  if (!isHeadersObjectExpr(call.expression.expression, headerObjVars)) {
    return false;
  }
  const arg = call.arguments[0];
  if (!arg) return false;
  const headerName = getStringLiteral(arg);
  if (headerName !== null && isSpoofableHeaderName(headerName)) {
    return false;
  }
  return true;
}

function exprUsesInboundHeader(
  node: ts.Node,
  headerVars: Set<string>,
  headerObjVars: Set<string>,
): boolean {
  for (const call of findAll(node, ts.isCallExpression)) {
    if (isDirectInboundHeaderRead(call, headerObjVars)) return true;
  }
  return hasIdentifierInSet(node, headerVars);
}

function isHeaderSecretComparison(
  bin: ts.BinaryExpression,
  headerVars: Set<string>,
  headerObjVars: Set<string>,
  secretVars: Set<string>,
): boolean {
  const leftHeader = exprUsesInboundHeader(bin.left, headerVars, headerObjVars);
  const rightHeader = exprUsesInboundHeader(bin.right, headerVars, headerObjVars);
  const leftSecret = exprUsesSecretEnv(bin.left, secretVars);
  const rightSecret = exprUsesSecretEnv(bin.right, secretVars);
  return (leftHeader && rightSecret) || (rightHeader && leftSecret);
}

function isFailClosedSecretMismatch(
  expr: ts.Expression,
  headerVars: Set<string>,
  headerObjVars: Set<string>,
  secretVars: Set<string>,
  matchBoolVars: Set<string>,
  mismatchBoolVars: Set<string>,
): boolean {
  const u = unwrapExpr(expr);
  if (ts.isIdentifier(u) && mismatchBoolVars.has(u.text)) {
    return true;
  }
  if (ts.isBinaryExpression(u)) {
    const op = u.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken) {
      return (
        isFailClosedSecretMismatch(
          u.left,
          headerVars,
          headerObjVars,
          secretVars,
          matchBoolVars,
          mismatchBoolVars,
        ) ||
        isFailClosedSecretMismatch(
          u.right,
          headerVars,
          headerObjVars,
          secretVars,
          matchBoolVars,
          mismatchBoolVars,
        )
      );
    }
    if (
      op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      op === ts.SyntaxKind.ExclamationEqualsToken
    ) {
      return isHeaderSecretComparison(u, headerVars, headerObjVars, secretVars);
    }
    return false;
  }
  if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = unwrapExpr(u.operand);
    if (ts.isIdentifier(inner) && matchBoolVars.has(inner.text)) {
      return true;
    }
    if (
      ts.isBinaryExpression(inner) &&
      (inner.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        inner.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)
    ) {
      return isHeaderSecretComparison(inner, headerVars, headerObjVars, secretVars);
    }
  }
  return false;
}

function hasInboundSecretHeaderGuard(root: ts.Node, sourceFile: ts.SourceFile): boolean {
  const decls = findAll(root, ts.isVariableDeclaration);
  const headerObjVars = new Set<string>();
  for (const decl of decls) {
    if (!decl.initializer) continue;
    if (ts.isObjectBindingPattern(decl.name)) {
      for (const el of decl.name.elements) {
        if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue;
        const propName =
          el.propertyName && ts.isIdentifier(el.propertyName)
            ? el.propertyName.text
            : el.name.text;
        if (propName === "headers") headerObjVars.add(el.name.text);
      }
      continue;
    }
    if (isHeadersObjectExpr(decl.initializer, headerObjVars)) {
      for (const bound of extractBoundIdentifiers(decl.name)) {
        headerObjVars.add(bound);
      }
    }
  }

  const headerVars = new Set<string>();
  for (let pass = 0; pass < 2; pass++) {
    for (const decl of decls) {
      if (!decl.initializer) continue;
      if (exprUsesInboundHeader(decl.initializer, headerVars, headerObjVars)) {
        for (const bound of extractBoundIdentifiers(decl.name)) {
          headerVars.add(bound);
        }
      }
    }
  }

  const secretVars = collectSecretEnvVars(root, sourceFile);
  const matchBoolVars = new Set<string>();
  const mismatchBoolVars = new Set<string>();

  for (const decl of decls) {
    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
    const init = unwrapExpr(decl.initializer);
    if (
      ts.isBinaryExpression(init) &&
      (init.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        init.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken) &&
      isHeaderSecretComparison(init, headerVars, headerObjVars, secretVars)
    ) {
      matchBoolVars.add(decl.name.text);
    } else if (
      isFailClosedSecretMismatch(
        init,
        headerVars,
        headerObjVars,
        secretVars,
        matchBoolVars,
        mismatchBoolVars,
      )
    ) {
      mismatchBoolVars.add(decl.name.text);
    }
  }

  for (const ifStmt of findAll(root, ts.isIfStatement)) {
    if (!statementAlwaysExits(ifStmt.thenStatement)) continue;
    if (
      isFailClosedSecretMismatch(
        ifStmt.expression,
        headerVars,
        headerObjVars,
        secretVars,
        matchBoolVars,
        mismatchBoolVars,
      )
    ) {
      return true;
    }
  }
  return false;
}

type DirectAuthOutcome = "enforced" | "returns_unverified" | "none";

function analyzeDirectAuth(root: ts.Node, sourceFile: ts.SourceFile): DirectAuthOutcome {
  if (hasEffectiveConstructEvent(root)) return "enforced";
  if (hasInboundSecretHeaderGuard(root, sourceFile)) return "enforced";

  const pkgs = getImportedPackages(sourceFile);
  const hasAuth0 = pkgs.has("@auth0/nextjs-auth0");

  let returnsAuthWithoutGuard = false;

  for (const call of findAll(root, ts.isCallExpression)) {
    const fullName = getCalleeName(call) ?? "";
    const method = getCalleeMethodName(call) ?? "";

    // Clerk `auth.protect()` and other throwing auth guards.
    if (ASSERTING_AUTH_METHODS.has(method)) {
      if (method !== "protect" || /auth/i.test(fullName)) {
        return "enforced";
      }
    }

    // `jose` `jwtVerify` enforces auth when uncaught, or returns a nullable payload when wrapped in `try/catch -> null` or preceded by `if (!token) return null`.
    if (method === "jwtVerify") {
      const nullableBefore = hasNullableReturnBefore(root, call);
      const swallowed = isSwallowedInTryCatch(call, root);
      if (!nullableBefore && !swallowed) {
        return "enforced";
      }
      const { vars, isReturned } = getAssignedAuthVars(call);
      if (!nullableBefore && vars.length > 0 && hasGuardOnAuthVars(root, vars)) {
        return "enforced";
      }
      if (isReturned || returnsAuthVar(root, vars) || hasNonNullReturn(root)) {
        returnsAuthWithoutGuard = true;
      }
      continue;
    }

    if (isWebhookVerifyCall(call, root, sourceFile)) {
      return "enforced";
    }

    const isAuth0Session =
      method === "getSession" &&
      !/supabase/i.test(fullName) &&
      (hasAuth0 || /(^|\.)auth0\.getSession$/i.test(fullName));
    const isResultAuth =
      RESULT_AUTH_METHODS.has(method) ||
      fullName.endsWith("auth.api.getSession") ||
      isAuth0Session;

    if (!isResultAuth) continue;

    if (isCallDirectlyInsideExitingIf(call)) {
      return "enforced";
    }

    const { vars, isReturned } = getAssignedAuthVars(call);
    if (vars.length > 0 && hasGuardOnAuthVars(root, vars)) {
      return "enforced";
    }
    if (isReturned || returnsAuthVar(root, vars)) {
      returnsAuthWithoutGuard = true;
    }
  }

  return returnsAuthWithoutGuard ? "returns_unverified" : "none";
}

function analyzeHelperAuth(
  root: ts.Node,
  sourceFile: ts.SourceFile,
  visiting: Set<ts.Node> = new Set(),
  memo: Map<ts.Node, DirectAuthOutcome> = new Map(),
): DirectAuthOutcome {
  const cached = memo.get(root);
  if (cached !== undefined) return cached;
  if (visiting.has(root)) return "none";
  visiting.add(root);

  const direct = analyzeDirectAuth(root, sourceFile);
  if (direct === "enforced") {
    visiting.delete(root);
    memo.set(root, "enforced");
    return "enforced";
  }

  let returnsAuthWithoutGuard = direct === "returns_unverified";

  for (const call of findAll(root, ts.isCallExpression)) {
    if (!ts.isIdentifier(call.expression)) continue;
    const calleeDecl = findDirectDeclarationInFile(sourceFile, call.expression.text);
    if (!calleeDecl || calleeDecl === root) continue;

    const subOutcome = analyzeHelperAuth(calleeDecl, sourceFile, visiting, memo);
    if (subOutcome === "enforced") {
      visiting.delete(root);
      memo.set(root, "enforced");
      return "enforced";
    }
    if (subOutcome === "returns_unverified") {
      if (isCallDirectlyInsideExitingIf(call)) {
        visiting.delete(root);
        memo.set(root, "enforced");
        return "enforced";
      }
      const { vars, isReturned } = getAssignedAuthVars(call);
      if (vars.length > 0 && hasGuardOnAuthVars(root, vars)) {
        visiting.delete(root);
        memo.set(root, "enforced");
        return "enforced";
      }
      if (isReturned || returnsAuthVar(root, vars)) {
        returnsAuthWithoutGuard = true;
      }
    }
  }

  visiting.delete(root);
  const outcome: DirectAuthOutcome = returnsAuthWithoutGuard ? "returns_unverified" : "none";
  memo.set(root, outcome);
  return outcome;
}

function checkHelperCallInRoute(
  routeBody: ts.Node,
  names: string[],
  helperDecl: ts.Node,
  helperSourceFile: ts.SourceFile,
): boolean {
  const outcome = analyzeHelperAuth(helperDecl, helperSourceFile);
  if (outcome === "enforced") return true;
  if (outcome === "none") return false;

  // Helper returns the auth result without checking it: require the route to guard the returned value.
  for (const call of findAll(routeBody, ts.isCallExpression)) {
    const method = getCalleeMethodName(call);
    if (!method || !names.includes(method)) continue;
    if (isCallDirectlyInsideExitingIf(call)) return true;
    const { vars } = getAssignedAuthVars(call);
    if (vars.length > 0 && hasGuardOnAuthVars(routeBody, vars)) {
      return true;
    }
  }
  return false;
}

const LOGGER_CALLEE_RE = /^(console|logger|log)\./i;

export function exprRejectsUnauthorized(expr: ts.Expression): boolean {
  const u = unwrapExpr(expr);
  if (ts.isCallExpression(u)) {
    const callee = getCalleeName(u) ?? "";
    if (LOGGER_CALLEE_RE.test(callee)) return false;
  }

  for (const num of findAll(u, ts.isNumericLiteral)) {
    if (num.text === "401") return true;
  }
  for (const lit of findAll(
    u,
    (n): n is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral =>
      ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n),
  )) {
    if (/\bunauthorized\b/i.test(lit.text)) return true;
  }
  for (const tpl of findAll(u, ts.isTemplateExpression)) {
    if (/\bunauthorized\b/i.test(tpl.head.text)) return true;
    if (tpl.templateSpans.some((s) => /\bunauthorized\b/i.test(s.literal.text))) return true;
  }
  return false;
}

function wrapperHasAuthSign(node: ts.Node): boolean {
  if (usesBareSupabaseGetSession(node)) return false;

  for (const call of findAll(node, ts.isCallExpression)) {
    const fullName = getCalleeName(call) ?? "";
    if (LOGGER_CALLEE_RE.test(fullName)) continue;
    const method = getCalleeMethodName(call) ?? "";
    if (method === "unauthorized" || UNKNOWN_AUTH_HINT_RE.test(method)) {
      return true;
    }
  }

  for (const stmt of findAll(node, ts.isThrowStatement)) {
    if (stmt.expression && exprRejectsUnauthorized(stmt.expression)) return true;
  }
  for (const stmt of findAll(node, ts.isReturnStatement)) {
    if (stmt.expression && exprRejectsUnauthorized(stmt.expression)) return true;
  }

  return false;
}

function getWrapperLocalSymbols(
  wrapper: ts.CallExpression,
  parsed: ParsedSourceFile,
  project: ProjectIndex,
) {
  let calleeExpr: ts.Expression = wrapper.expression;
  while (ts.isCallExpression(calleeExpr)) {
    calleeExpr = calleeExpr.expression;
  }
  const bindings = new Map(
    getLocalImportBindings(parsed, project).map((b) => [b.localName, b]),
  );
  if (ts.isIdentifier(calleeExpr)) {
    const b = bindings.get(calleeExpr.text);
    if (b) return [{ target: b.target, importedName: b.importedName, localName: b.localName }];
  } else if (
    ts.isPropertyAccessExpression(calleeExpr) &&
    ts.isIdentifier(calleeExpr.expression)
  ) {
    const b = bindings.get(calleeExpr.expression.text);
    if (b) {
      const symName = b.importedName === "*" ? calleeExpr.name.text : b.importedName;
      return [{ target: b.target, importedName: symName, localName: b.localName }];
    }
  }
  return [];
}

export interface AuthCheckResult {
  hasAuth: boolean;
  hasUnknownAuthHint: boolean;
  onlySupabaseGetSession: boolean;
  usesUnverifiedDecode?: boolean;
}

export function checkAuthStatus(
  root: ts.Node,
  parsed: ParsedSourceFile,
  project: ProjectIndex,
  wrapperCalls: ts.CallExpression[] = [],
): AuthCheckResult {
  if (analyzeDirectAuth(root, parsed.sourceFile) === "enforced") {
    return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
  }

  // Same-file helper calls.
  const calledNames = new Set(
    findAll(root, ts.isCallExpression)
      .map((c) => getCalleeMethodName(c))
      .filter((n): n is string => Boolean(n)),
  );
  for (const name of calledNames) {
    const decl = findNamedDeclarationInFile(parsed.sourceFile, name);
    if (decl && decl !== root && checkHelperCallInRoute(root, [name], decl, parsed.sourceFile)) {
      return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
    }
  }

  // Wrapper functions (`auth(async (req) => ...)`, `withAuth(...)`, `withAuth({...})(fn)`, `authActionClient.action(...)`).
  let hasUnknownWrapperOrHint = false;
  let wrapperBareSupabase = false;
  for (const wrapper of wrapperCalls) {
    const wrapperExprText = wrapper.expression.getText();
    const wrapperMethod = getCalleeMethodName(wrapper) ?? "";

    // Auth.js `export const POST = auth(async (req) => { if (!req.auth) return 401; ... })`
    if (wrapperMethod === "auth") {
      const guardsReqAuth = findAll(root, ts.isIfStatement).some(
        (ifStmt) =>
          /\.\s*auth\b/.test(ifStmt.expression.getText()) &&
          statementAlwaysExits(ifStmt.thenStatement),
      );
      if (guardsReqAuth) {
        return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
      }
    }

    const localDecl = findNamedDeclarationInFile(parsed.sourceFile, wrapperMethod);
    const resolvedWrapperNodes: ts.Node[] = [];
    if (localDecl) {
      if (analyzeHelperAuth(localDecl, parsed.sourceFile) === "enforced") {
        return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
      }
      resolvedWrapperNodes.push(localDecl);
    }

    for (const sym of getWrapperLocalSymbols(wrapper, parsed, project)) {
      const resolved = resolveExportedDeclaration(sym.target, sym.importedName, project);
      if (!resolved) continue;
      if (analyzeHelperAuth(resolved.node, resolved.file.sourceFile) === "enforced") {
        return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
      }
      resolvedWrapperNodes.push(resolved.node);
    }

    if (resolvedWrapperNodes.some((n) => usesBareSupabaseGetSession(n))) {
      wrapperBareSupabase = true;
      continue;
    }

    if (
      KNOWN_AUTH_WRAPPERS_RE.test(wrapperMethod) ||
      /\bauthActionClient\b/i.test(wrapperExprText) ||
      KNOWN_AUTH_WRAPPERS_RE.test(wrapperExprText)
    ) {
      return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
    }

    for (const sym of getCalledLocalSymbols(wrapper, parsed, project)) {
      const resolved = resolveExportedDeclaration(sym.target, sym.importedName, project);
      if (resolved && analyzeHelperAuth(resolved.node, resolved.file.sourceFile) === "enforced") {
        return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
      }
    }

    if (resolvedWrapperNodes.some((n) => wrapperHasAuthSign(n))) {
      hasUnknownWrapperOrHint = true;
    }

    if (UNKNOWN_AUTH_HINT_RE.test(wrapperExprText)) {
      hasUnknownWrapperOrHint = true;
    }
  }

  // One-hop imported symbols (including barrel re-exports), checking ONLY the called symbol.
  const calledSymbols = getCalledLocalSymbols(root, parsed, project);
  for (const { target, importedName, localName } of calledSymbols) {
    const resolved = resolveExportedDeclaration(target, importedName, project);
    if (!resolved) continue;
    if (checkHelperCallInRoute(root, [localName, importedName], resolved.node, resolved.file.sourceFile)) {
      return { hasAuth: true, hasUnknownAuthHint: false, onlySupabaseGetSession: false };
    }
  }

  // Detect unknown auth-like call names so callers get `medium` instead of a noisy `critical`.
  if (!hasUnknownWrapperOrHint) {
    for (const name of calledNames) {
      if (UNKNOWN_AUTH_HINT_RE.test(name) && name !== "getSession" && name !== "jwtVerify") {
        hasUnknownWrapperOrHint = true;
        break;
      }
    }
  }

  if (!hasUnknownWrapperOrHint) {
    for (const call of findAll(root, ts.isCallExpression)) {
      const method = getCalleeMethodName(call);
      if (!method) continue;
      const fullName = getCalleeName(call) ?? "";
      const isNonSupabaseGetSession =
        method === "getSession" &&
        !/supabase/i.test(fullName) &&
        !/\.auth\.getSession$/i.test(fullName);
      if (!GUARDED_CURRENT_AUTH_HINT_RE.test(method) && !isNonSupabaseGetSession) continue;
      if (isCallDirectlyInsideExitingIf(call)) {
        hasUnknownWrapperOrHint = true;
        break;
      }
      const { vars } = getAssignedAuthVars(call);
      if (vars.length > 0 && hasGuardOnAuthVars(root, vars)) {
        hasUnknownWrapperOrHint = true;
        break;
      }
    }
  }

  const calledUnits = getCalledUnits(root, parsed, project);
  const bareSession =
    wrapperBareSupabase ||
    usesBareSupabaseGetSession(root) ||
    calledUnits.some((u) => usesBareSupabaseGetSession(u.node));

  const unverifiedDecode =
    usesUnverifiedDecodeJwt(root) ||
    calledUnits.some((u) => usesUnverifiedDecodeJwt(u.node));

  return {
    hasAuth: false,
    hasUnknownAuthHint: hasUnknownWrapperOrHint && !bareSession && !unverifiedDecode,
    onlySupabaseGetSession: bareSession,
    usesUnverifiedDecode: unverifiedDecode,
  };
}

// Verified webhook signatures and internal secret headers prove the caller is a trusted server and not a user
export function hasServerToServerCheck(root: ts.Node, parsed: ParsedSourceFile, project: ProjectIndex): boolean {
  const units = [{ file: parsed, node: root }, ...getCalledUnits(root, parsed, project)];
  return units.some(
    ({ node, file }) =>
      hasEffectiveConstructEvent(node) ||
      hasInboundSecretHeaderGuard(node, file.sourceFile) ||
      findAll(node, ts.isCallExpression).some((call) => isWebhookVerifyCall(call, node, file.sourceFile)),
  );
}

function isBoundInside(name: string, fn: ts.FunctionLikeDeclaration): boolean {
  return (
    findAll(fn, ts.isParameter).some((p) => extractBoundIdentifiers(p.name).includes(name)) ||
    findAll(fn, ts.isVariableDeclaration).some((d) => extractBoundIdentifiers(d.name).includes(name))
  );
}

function isFixedRecipientExpr(
  expr: ts.Expression,
  fn: ts.FunctionLikeDeclaration,
  visited: Set<string> = new Set(),
): boolean {
  const u = unwrapExpr(expr);
  if (ts.isStringLiteralLike(u)) return true;
  if (ts.isArrayLiteralExpression(u)) {
    return u.elements.length > 0 && u.elements.every((el) => isFixedRecipientExpr(el, fn, visited));
  }
  if (ts.isPropertyAccessExpression(u)) {
    if (u.expression.getText() === "process.env") return true;
    // `siteConfig.email`, where `siteConfig` is imported or module-level.
    let base: ts.Expression = u;
    while (ts.isPropertyAccessExpression(base)) base = unwrapExpr(base.expression);
    return ts.isIdentifier(base) && base.text !== "process" && !isBoundInside(base.text, fn);
  }
  if (ts.isElementAccessExpression(u)) {
    return (
      u.expression.getText() === "process.env" &&
      ts.isStringLiteralLike(unwrapExpr(u.argumentExpression))
    );
  }
  if (ts.isBinaryExpression(u)) {
    const op = u.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) {
      return isFixedRecipientExpr(u.left, fn, visited) && isFixedRecipientExpr(u.right, fn, visited);
    }
    return false;
  }
  if (ts.isIdentifier(u)) {
    if (!isBoundInside(u.text, fn)) return true;
    if (visited.has(u.text)) return false;
    // `const to = process.env.CONTACT_EMAIL` inside the handler.
    const decls = findAll(fn, ts.isVariableDeclaration).filter((d) =>
      extractBoundIdentifiers(d.name).includes(u.text),
    );
    const decl = decls[0];
    if (decls.length !== 1 || !decl?.initializer || !ts.isIdentifier(decl.name)) return false;
    if (!(ts.getCombinedNodeFlags(decl) & ts.NodeFlags.Const)) return false;
    if (findAll(decl.initializer, ts.isIdentifier).some((id) => id.text === u.text)) return false;
    visited.add(u.text);
    const ok = isFixedRecipientExpr(decl.initializer, fn, visited);
    visited.delete(u.text);
    return ok;
  }
  return false;
}

/**
 * Returns true if every paid call in this handler is a Resend call with a fixed server-side `to`
 * address (typical public contact form sending only to your own team inbox).
 */
export function isFixedRecipientContactForm(
  paidCalls: PaidApiCall[],
  fn: ts.FunctionLikeDeclaration,
  isServerAction: boolean,
): boolean {
  if (paidCalls.length === 0) return false;
  if (!paidCalls.every((p) => p.provider === "Resend")) return false;

  const inputs: ClientInputs = collectClientInputs(fn, isServerAction);

  for (const { call } of paidCalls) {
    const firstArg = call.arguments[0];
    if (!firstArg) return false;

    const payloads = ts.isArrayLiteralExpression(firstArg)
      ? firstArg.elements.filter(ts.isObjectLiteralExpression)
      : ts.isObjectLiteralExpression(firstArg)
        ? [firstArg]
        : [];

    if (payloads.length === 0) return false;

    for (const obj of payloads) {
      const toProp = findObjectPropertyAssignments(obj).find((p) => p.name === "to");
      if (!toProp) return false;
      const toExpr = unwrapExpr(toProp.value);

      if (!isFixedRecipientExpr(toExpr, fn)) return false;

      // If `to` comes from client input (including `[body.email]`), it is NOT a fixed-recipient contact form.
      if (getClientFieldName(toExpr, inputs)) return false;
      if (
        ts.isArrayLiteralExpression(toExpr) &&
        toExpr.elements.some((el) => Boolean(getClientFieldName(el, inputs)))
      ) {
        return false;
      }
    }
  }

  return true;
}
