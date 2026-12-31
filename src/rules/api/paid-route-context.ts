import ts from "typescript";
import { findAll, getCalledUnits, getCalleeMethodName, getCalleeName, type ProjectIndex } from "../../core/ast.js";
import type { ParsedSourceFile } from "../../core/runner.js";
import {
  type ClientInputs,
  collectClientInputs,
  type DiscoveredHandler,
  findObjectPropertyAssignments,
  getClientFieldName,
  getRootObjectName,
  unwrapExpr,
} from "../billing/helpers.js";
import { statementAlwaysExits } from "../stripe/helpers.js";
import {
  exprRejectsUnauthorized,
  extractBoundIdentifiers,
  getAssignedAuthVars,
  GUARDED_CURRENT_AUTH_HINT_RE,
  type PaidApiCall,
} from "./helpers.js";

const LIMITER_NAME_RE = /rate_?limit|limiter/i;
const LIMITER_METHOD_RE = /^(limit|check|consume|blockUntilReady)$/;
// Fields and helper results that are true when the request is allowed
const ALLOWED_NAME_RE = /^(success|ok|allowed|isAllowed|remaining)$|success$/i;

function isLimiterCall(call: ts.CallExpression): boolean {
  const method = getCalleeMethodName(call) ?? "";
  if (LIMITER_NAME_RE.test(method)) return true;
  if (!LIMITER_METHOD_RE.test(method) || !ts.isPropertyAccessExpression(call.expression)) return false;
  return LIMITER_NAME_RE.test(getCalleeName(call) ?? call.expression.expression.getText());
}

// Rejects `if (success) return ...` which exits for allowed requests and lets blocked ones through
function exitsWhenAllowed(condition: ts.Expression): boolean {
  const u = unwrapExpr(condition);
  const name = ts.isIdentifier(u) ? u.text : ts.isPropertyAccessExpression(u) ? u.name.text : null;
  return name !== null && ALLOWED_NAME_RE.test(name);
}

// True when a rate limit result is checked and blocks the request before the paid call
export function hasEnforcedRateLimit(body: ts.Node, paidCall: ts.CallExpression): boolean {
  const guards = findAll(body, ts.isIfStatement).filter(
    (s) =>
      s.getEnd() <= paidCall.getStart() &&
      statementAlwaysExits(s.thenStatement) &&
      !exitsWhenAllowed(s.expression),
  );
  if (guards.length === 0) return false;

  return findAll(body, ts.isCallExpression)
    .filter(isLimiterCall)
    .some((call) => {
      const { vars } = getAssignedAuthVars(call);
      return guards.some(
        (guard) =>
          (call.getStart() >= guard.expression.getStart() && call.getEnd() <= guard.expression.getEnd()) ||
          (guard.getStart() > call.getStart() &&
            findAll(guard.expression, ts.isIdentifier).some((id) => vars.includes(id.text))),
      );
    });
}

const ACCOUNT_EMAIL_WORDS = new Set([
  "login",
  "signin",
  "signup",
  "register",
  "registration",
  "reset",
  "forgot",
  "verification",
  "verify",
  "otp",
  "magic",
  "welcome",
  "newsletter",
  "subscribe",
  "waitlist",
]);
const EMAIL_CONTENT_FIELDS = new Set(["html", "text", "subject", "body", "message", "content"]);

function namesAccountEmail(name: string): boolean {
  const words = name
    .replace(/([a-z])([A-Z])/g, "$1-$2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1-$2")
    .toLowerCase()
    .split(/[^a-z]+/);
  return words.some((w, i) => ACCOUNT_EMAIL_WORDS.has(w) || ACCOUNT_EMAIL_WORDS.has(`${w}${words[i + 1] ?? ""}`));
}

/**
 * Login, reset, welcome and newsletter emails can't require a login so a missing auth check is expected
 * Handlers that let the caller write the email are never treated this way
 */
export function isAccountEmailHandler(routeFile: string, handler: DiscoveredHandler, paidCalls: PaidApiCall[]): boolean {
  if (!paidCalls.every((p) => p.provider === "Resend")) return false;

  const routePath = /(?:^|\/)app\/(.*)\/route\.[jt]sx?$/.exec(routeFile)?.[1] ?? "";
  const names = [routePath, handler.name, ...paidCalls.map((p) => getCalleeMethodName(p.call) ?? "")];
  if (!names.some(namesAccountEmail)) return false;

  const inputs = collectClientInputs(handler.node, handler.isServerAction);
  return !paidCalls.some(({ call }) =>
    call.arguments.some((arg) =>
      findObjectPropertyAssignments(arg).some(
        (p) => EMAIL_CONTENT_FIELDS.has(p.name) && getClientFieldName(p.value, inputs) !== null,
      ),
    ),
  );
}

// These only read what the caller sent so a missing value proves nothing about who they are
const REQUEST_READ_RE = /^(json|text|formData|headers|cookies|get)$/;

function readsClientInput(call: ts.CallExpression, inputs: ClientInputs): boolean {
  return findAll(call, ts.isIdentifier).some(
    (id) => getClientFieldName(id, inputs) !== null || getRootObjectName(id, inputs) !== null,
  );
}

// `req.json().catch(() => null)` is still a request read
function getAwaitedName(call: ts.CallExpression): string {
  const name = getCalleeMethodName(call) ?? "";
  if (name !== "catch" || !ts.isPropertyAccessExpression(call.expression)) return name;
  const inner = unwrapExpr(call.expression.expression);
  return ts.isCallExpression(inner) ? getAwaitedName(inner) : name;
}

function getAwaitedLookups(root: ts.Node, inputs: ClientInputs | null): ts.CallExpression[] {
  return findAll(root, ts.isAwaitExpression)
    .map((a) => unwrapExpr(a.expression))
    .filter(ts.isCallExpression)
    .filter(
      (call) =>
        !REQUEST_READ_RE.test(getAwaitedName(call)) && !(inputs && readsClientInput(call, inputs)),
    );
}

function getExitStatements(stmt: ts.Statement): (ts.ReturnStatement | ts.ThrowStatement)[] {
  return findAll(stmt, (n): n is ts.ReturnStatement | ts.ThrowStatement => ts.isReturnStatement(n) || ts.isThrowStatement(n));
}

// A guard inside another `if` or a nested function may never run
function alwaysRuns(node: ts.Node, root: ts.Node): boolean {
  for (let current = node.parent; current && current !== root; current = current.parent) {
    if (ts.isIfStatement(current) || ts.isCatchClause(current) || ts.isConditionalExpression(current)) return false;
    if (ts.isFunctionLike(current) || ts.isSwitchStatement(current)) return false;
  }
  return true;
}

// Finds `me` in `me?.id`, `result.rows[0]` or `!me`
function getSourceVar(expr: ts.Expression): string | null {
  let current = unwrapExpr(expr);
  while (true) {
    if (ts.isPropertyAccessExpression(current) || ts.isElementAccessExpression(current)) {
      current = unwrapExpr(current.expression);
    } else if (ts.isPrefixUnaryExpression(current)) {
      current = unwrapExpr(current.operand);
    } else if (ts.isBinaryExpression(current)) {
      current = unwrapExpr(current.left);
    } else {
      return ts.isIdentifier(current) ? current.text : null;
    }
  }
}

function withDerivedVars(root: ts.Node, seedVars: string[]): Set<string> {
  const vars = new Set(seedVars);
  for (const decl of findAll(root, ts.isVariableDeclaration)) {
    const source = decl.initializer && getSourceVar(decl.initializer);
    if (source && vars.has(source)) extractBoundIdentifiers(decl.name).forEach((name) => vars.add(name));
  }
  return vars;
}

function checksLookup(guard: ts.IfStatement, root: ts.Node, lookups: ts.CallExpression[]): boolean {
  const condition = guard.expression;
  // Skips property names so `parsed.success` does not match a `success` variable
  const names = findAll(condition, ts.isIdentifier)
    .filter((id) => !(ts.isPropertyAccessExpression(id.parent) && id.parent.name === id))
    .map((id) => id.text);
  return lookups.some((call) => {
    if (call.getStart() >= condition.getStart() && call.getEnd() <= condition.getEnd()) return true;
    if (call.getEnd() > guard.getStart()) return false;
    const vars = withDerivedVars(root, getAssignedAuthVars(call).vars);
    return names.some((name) => vars.has(name));
  });
}

// True for a helper like `requireStaff()` that throws when the caller is not allowed
function throwsForUnknownCallers(helper: ts.Node): boolean {
  const lookups = getAwaitedLookups(helper, null);
  const userLookups = lookups.filter((call) => GUARDED_CURRENT_AUTH_HINT_RE.test(getCalleeMethodName(call) ?? ""));
  return findAll(helper, ts.isIfStatement).some((guard) => {
    if (!statementAlwaysExits(guard.thenStatement)) return false;
    const exits = getExitStatements(guard.thenStatement);
    if (exits.length === 0 || !exits.every(ts.isThrowStatement)) return false;
    const saysUnauthorized = exits.every((e) => e.expression && exprRejectsUnauthorized(e.expression));
    return checksLookup(guard, helper, saysUnauthorized ? lookups : userLookups);
  });
}

/**
 * True when the handler looks the caller up and answers 401 before the paid cal or awaits a helper that throws
 * The lookup itself is unknown so this only lowers the severity
 */
export function rejectsUnknownCallers(
  handler: DiscoveredHandler,
  paidCall: ts.CallExpression,
  file: ParsedSourceFile,
  project: ProjectIndex,
): boolean {
  const body = handler.node.body;
  if (!body) return false;
  const inputs = collectClientInputs(handler.node, handler.isServerAction);
  const lookups = getAwaitedLookups(body, inputs);

  const hasGuard = findAll(body, ts.isIfStatement).some((guard) => {
    if (guard.getEnd() > paidCall.getStart() || !alwaysRuns(guard, body)) return false;
    if (!statementAlwaysExits(guard.thenStatement)) return false;
    const exits = getExitStatements(guard.thenStatement);
    return (
      exits.length > 0 &&
      exits.every((e) => e.expression && exprRejectsUnauthorized(e.expression)) &&
      checksLookup(guard, body, lookups)
    );
  });
  if (hasGuard) return true;

  return findAll(body, ts.isAwaitExpression).some((a) => {
    const call = unwrapExpr(a.expression);
    if (!ts.isCallExpression(call) || call.getEnd() > paidCall.getStart() || !alwaysRuns(a, body)) return false;
    return getCalledUnits(call, file, project).some((unit) => throwsForUnknownCallers(unit.node));
  });
}
