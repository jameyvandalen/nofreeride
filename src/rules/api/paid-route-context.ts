import ts from "typescript";
import { findAll, getCalleeMethodName, getCalleeName } from "../../core/ast.js";
import {
  collectClientInputs,
  type DiscoveredHandler,
  findObjectPropertyAssignments,
  getClientFieldName,
  unwrapExpr,
} from "../billing/helpers.js";
import { statementAlwaysExits } from "../stripe/helpers.js";
import { getAssignedAuthVars, type PaidApiCall } from "./helpers.js";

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
