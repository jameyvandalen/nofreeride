import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalleeMethodName,
  getCalleeName,
  getCalledUnits,
  getStringLiteral,
  makeFinding,
  type ProjectIndex,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { hasServerToServerCheck } from "../api/helpers.js";
import { isStripeSdkCall, isStripeWebhookRoute, statementAlwaysExits } from "../stripe/helpers.js";
import {
  type ClientInputs,
  collectClientInputs,
  type DiscoveredHandler,
  getClientFieldName,
  getHandlerFunctions,
  hasAdminAuthorization,
  isUserAccountTableName,
  unwrapExpr,
} from "./helpers.js";

// Compared after lowercasing and removing underscores so `subscription_tier` and `subscriptionTier` both match
const PLAN_FIELDS = new Set([
  "plan",
  "tier",
  "plantype",
  "plantier",
  "planname",
  "currentplan",
  "subscriptiontier",
  "subscriptionplan",
  "membershiptier",
  "membershipplan",
  "accounttier",
]);

const STATUS_FIELDS = new Set(["status", "subscriptionstatus", "planstatus"]);
const PENDING_STATUS_RE = /^(pending|incomplete|requested|awaiting_payment)$/i;

const PAYMENT_NOTE =
  "A payment check was found, but the plan still comes from the request. Make sure it matches what was actually paid for.";
const PERMISSION_NOTE =
  "An unrecognized permission check was found. Make sure only trusted staff can reach this code.";

const ADMIN_NAME_RE = /admin/i;
// `supabaseAdmin` and `createAdminClient()` are privileged database clients, not permission checks
const ADMIN_CLIENT_RE = /(supabase|firebase|client|sdk|database|db)/i;
const ADMIN_ROLE_RE = /^(super[_-]?)?admin$/i;
const PERMISSION_CALL_RE =
  /^(require|assert|ensure|enforce|check|verify|has|is|can)\w*(role|permission|access|staff|founder|internal|superuser|moderator|operator)/i;
// `ownerId` is left out because owning a record does not make someone staff
const PERMISSION_FLAG_RE = /^(user_?)?role$|^(is_?)?(owner|staff|superuser|founder|moderator)$/i;
const PAYMENT_CALL_RE =
  /^(verify|validate|confirm|capture|check)\w*(payment|signature|purchase|receipt|transaction|order)/i;
const PAYMENT_PROVIDER_RE = /^(razorpay|paypal|paystack|paddle|polar|lemonsqueezy|flutterwave|mollie)\b/i;

const normalize = (name: string): string => name.replaceAll("_", "").toLowerCase();

function isAdminName(name: string): boolean {
  return ADMIN_NAME_RE.test(name) && !ADMIN_CLIENT_RE.test(name);
}

function getStaticPropName(node: ts.ObjectLiteralElementLike): string | null {
  if (!node.name) return null;
  if (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) return node.name.text;
  return null;
}

function resolveObjectLiteral(expr: ts.Expression | undefined, fn: ts.Node): ts.ObjectLiteralExpression | null {
  if (!expr) return null;
  const u = unwrapExpr(expr);
  if (ts.isObjectLiteralExpression(u)) return u;
  if (!ts.isIdentifier(u)) return null;
  const decls = findAll(fn, ts.isVariableDeclaration).filter(
    (d) => ts.isIdentifier(d.name) && d.name.text === u.text && d.initializer,
  );
  if (decls.length !== 1) return null;
  const init = unwrapExpr(decls[0]!.initializer!);
  return ts.isObjectLiteralExpression(init) ? init : null;
}

function getProp(obj: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const prop of obj.properties) {
    if (getStaticPropName(prop) !== name) continue;
    if (ts.isPropertyAssignment(prop)) return prop.initializer;
    if (ts.isShorthandPropertyAssignment(prop)) return prop.name;
  }
  return undefined;
}

interface PayloadProp {
  name: string;
  value: ts.Expression;
  node: ts.Node;
}

// Top level fields only + fields inside conditional spreads like `...(plan && { plan })`.
function collectPayloadProps(obj: ts.ObjectLiteralExpression): PayloadProp[] {
  const props: PayloadProp[] = [];
  for (const prop of obj.properties) {
    const name = getStaticPropName(prop);
    if (name && ts.isPropertyAssignment(prop)) props.push({ name, value: prop.initializer, node: prop });
    else if (name && ts.isShorthandPropertyAssignment(prop)) props.push({ name, value: prop.name, node: prop });
    else if (ts.isSpreadAssignment(prop)) {
      const stack = [unwrapExpr(prop.expression)];
      while (stack.length > 0) {
        const u = stack.pop()!;
        if (ts.isObjectLiteralExpression(u)) props.push(...collectPayloadProps(u));
        else if (ts.isConditionalExpression(u)) stack.push(unwrapExpr(u.whenTrue), unwrapExpr(u.whenFalse));
        else if (ts.isBinaryExpression(u)) stack.push(unwrapExpr(u.right));
      }
    }
  }
  return props;
}

interface AccountWrite {
  table: string;
  isIdentifier: boolean;
  payloads: ts.ObjectLiteralExpression[];
}

function getLastName(expr: ts.Expression | undefined): string | null {
  if (!expr) return null;
  const u = unwrapExpr(expr);
  if (ts.isIdentifier(u)) return u.text;
  if (ts.isPropertyAccessExpression(u)) return u.name.text;
  return null;
}

function getAccountWrite(call: ts.CallExpression, fn: ts.Node): AccountWrite | null {
  if (!ts.isPropertyAccessExpression(call.expression) || isStripeSdkCall(call)) return null;
  const method = call.expression.name.text;
  const receiver = call.expression.expression;
  const present = (...objs: (ts.ObjectLiteralExpression | null)[]): ts.ObjectLiteralExpression[] =>
    objs.filter((o): o is ts.ObjectLiteralExpression => o !== null);

  if (method === "update" || method === "upsert") {
    const fromCall = findAll(receiver, ts.isCallExpression).find((c) => getCalleeMethodName(c) === "from");
    if (fromCall) {
      const table = getStringLiteral(fromCall.arguments[0]);
      return table ? { table, isIdentifier: false, payloads: present(resolveObjectLiteral(call.arguments[0], fn)) } : null;
    }
  }

  // Drizzle `db.update(users).set({ ... })`
  if (method === "set") {
    const updateCall = findAll(receiver, ts.isCallExpression).find((c) => getCalleeMethodName(c) === "update");
    const table = getLastName(updateCall?.arguments[0]);
    return table ? { table, isIdentifier: true, payloads: present(resolveObjectLiteral(call.arguments[0], fn)) } : null;
  }

  const table = getLastName(receiver);
  if (!table) return null;

  // Prisma `db.user.update({ where, data })` and `db.user.upsert({ where, update, create })`
  if (method === "update" || method === "updateMany" || method === "upsert") {
    const arg = resolveObjectLiteral(call.arguments[0], fn);
    if (!arg) return null;
    const fields = method === "upsert" ? ["update", "create"] : ["data"];
    return { table, isIdentifier: true, payloads: present(...fields.map((f) => resolveObjectLiteral(getProp(arg, f), fn))) };
  }

  // Mongoose `User.findByIdAndUpdate(id, { plan })` or `{ $set: { plan } }`
  if (method === "updateOne" || method === "findByIdAndUpdate" || method === "findOneAndUpdate") {
    const arg = resolveObjectLiteral(call.arguments[1], fn);
    if (!arg) return null;
    return { table, isIdentifier: true, payloads: present(arg, resolveObjectLiteral(getProp(arg, "$set"), fn)) };
  }

  return null;
}

function isClientPlanValue(value: ts.Expression, inputs: ClientInputs): boolean {
  let expr = unwrapExpr(value);
  while (
    ts.isCallExpression(expr) &&
    ts.isPropertyAccessExpression(expr.expression) &&
    /^(toUpperCase|toLowerCase|trim|toString)$/.test(expr.expression.name.text)
  ) {
    expr = unwrapExpr(expr.expression.expression);
  }
  return getClientFieldName(expr, inputs) !== null;
}

function findPlanWrite(call: ts.CallExpression, fn: ts.Node, inputs: ClientInputs): PayloadProp | null {
  const write = getAccountWrite(call, fn);
  if (!write || !isUserAccountTableName(write.table, write.isIdentifier)) return null;

  for (const payload of write.payloads) {
    const props = collectPayloadProps(payload);
    const isPending = props.some(
      (p) => STATUS_FIELDS.has(normalize(p.name)) && PENDING_STATUS_RE.test(getStringLiteral(p.value) ?? ""),
    );
    if (isPending) continue;
    const plan = props.find((p) => PLAN_FIELDS.has(normalize(p.name)) && isClientPlanValue(p.value, inputs));
    if (plan) return plan;
  }
  return null;
}

// An `if` that leaves the handler before the write
function exitingGuardsBefore(body: ts.Node, write: ts.Node): ts.IfStatement[] {
  return findAll(body, ts.isIfStatement).filter(
    (s) => s.getEnd() <= write.getStart() && statementAlwaysExits(s.thenStatement),
  );
}

function hasCustomAdminCheck(body: ts.Node, guards: ts.IfStatement[], inputs: ClientInputs): boolean {
  for (const call of findAll(body, ts.isCallExpression)) {
    // `requireAdminUser()`, `await assertIsAdmin(user)` or `authorize(req, "admin")`
    const method = getCalleeMethodName(call) ?? "";
    if (/^(require|assert|ensure|enforce|verify|check|guard|with)/i.test(method) && isAdminName(method)) return true;
    if (
      /^(authorize|require|assert|ensure|enforce|check|verify|guard)/i.test(method) &&
      call.arguments.some((a) => ADMIN_ROLE_RE.test(getStringLiteral(a) ?? ""))
    ) {
      return true;
    }
  }
  // `if (user.role !== "SuperAdmin") return 403`
  const checksAdminRole = guards.some((guard) =>
    findAll(guard.expression, ts.isBinaryExpression).some((cmp) => {
      const op = cmp.operatorToken.getText();
      if (op !== "!==" && op !== "!=") return false;
      const other = ADMIN_ROLE_RE.test(getStringLiteral(cmp.right) ?? "")
        ? cmp.left
        : ADMIN_ROLE_RE.test(getStringLiteral(cmp.left) ?? "")
          ? cmp.right
          : null;
      return other !== null && !getClientFieldName(other, inputs);
    }),
  );
  if (checksAdminRole) return true;
  // `if (!isAdminEmail(user.email)) return 403` or `if (!ADMIN_EMAILS.includes(user.email)) return 403`
  return guards.some((guard) =>
    findAll(guard.expression, ts.isIdentifier).some((id) => {
      if (!isAdminName(id.text)) return false;
      const isProp = ts.isPropertyAccessExpression(id.parent) && id.parent.name === id;
      return !getClientFieldName(isProp ? (id.parent as ts.Expression) : id, inputs);
    }),
  );
}

function comparesPlanToFree(condition: ts.Expression, operator: "===" | "!==", inputs: ClientInputs): boolean {
  const cond = unwrapExpr(condition);
  if (!ts.isBinaryExpression(cond)) return false;
  const op = cond.operatorToken.getText();
  if (op !== operator && op !== operator.slice(0, -1)) return false;
  return (
    (/^free$/i.test(getStringLiteral(cond.right) ?? "") && isClientPlanValue(cond.left, inputs)) ||
    (/^free$/i.test(getStringLiteral(cond.left) ?? "") && isClientPlanValue(cond.right, inputs))
  );
}

// `if (plan !== "free") return ...` before the write or the write inside `if (plan === "free") { ... }`.
function allowsOnlyFree(write: ts.Node, guards: ts.IfStatement[], inputs: ClientInputs): boolean {
  if (guards.some((guard) => comparesPlanToFree(guard.expression, "!==", inputs))) return true;
  for (let node = write; node.parent; node = node.parent) {
    const { parent } = node;
    if (ts.isIfStatement(parent) && parent.thenStatement === node && comparesPlanToFree(parent.expression, "===", inputs)) {
      return true;
    }
  }
  return false;
}

// `if (paymentsEnabled && plan !== "free") return ...` blocks paid plans but only when the condition holds
function blocksPaidPlansConditionally(guards: ts.IfStatement[], inputs: ClientInputs): boolean {
  return guards.some((guard) => {
    const cond = unwrapExpr(guard.expression);
    if (!ts.isBinaryExpression(cond) || cond.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandToken) return false;
    const mentionsPlan = (expr: ts.Expression): boolean =>
      findAll(expr, (n): n is ts.Expression => ts.isIdentifier(n) || ts.isPropertyAccessExpression(n)).some((n) =>
        isClientPlanValue(n, inputs),
      );
    return (
      (comparesPlanToFree(cond.right, "!==", inputs) && !mentionsPlan(cond.left)) ||
      (comparesPlanToFree(cond.left, "!==", inputs) && !mentionsPlan(cond.right))
    );
  });
}

// `if (RANK[newTier] > RANK[currentTier]) return ...` blocks upgrades so only downgrades reach the write
function allowsOnlyDowngrade(guards: ts.IfStatement[], inputs: ClientInputs): boolean {
  const isRankOfClientPlan = (expr: ts.Expression): boolean => {
    const u = unwrapExpr(expr);
    return ts.isElementAccessExpression(u) && isClientPlanValue(u.argumentExpression, inputs);
  };
  return guards.some((guard) => {
    const cond = unwrapExpr(guard.expression);
    if (!ts.isBinaryExpression(cond)) return false;
    const op = cond.operatorToken.getText();
    return (
      ((op === ">" || op === ">=") && isRankOfClientPlan(cond.left)) ||
      ((op === "<" || op === "<=") && isRankOfClientPlan(cond.right))
    );
  });
}

function checksPermissionFlag(guards: ts.IfStatement[], inputs: ClientInputs): boolean {
  return guards.some((guard) =>
    findAll(guard.expression, ts.isIdentifier).some((id) => {
      if (!PERMISSION_FLAG_RE.test(id.text)) return false;
      const isProp = ts.isPropertyAccessExpression(id.parent) && id.parent.name === id;
      return !getClientFieldName(isProp ? (id.parent as ts.Expression) : id, inputs);
    }),
  );
}

function isDevelopmentOnly(guards: ts.IfStatement[]): boolean {
  return guards.some((guard) => {
    const text = guard.expression.getText().replace(/\s+/g, "");
    return /process\.env\.NODE_ENV(===?["']production["']|!==?["'](development|test)["'])/.test(text);
  });
}

function getSafeguard(
  handler: DiscoveredHandler,
  write: ts.Node,
  inputs: ClientInputs,
  project: ProjectIndex,
): "safe" | "payment" | "permission" | null {
  const body = handler.node.body!;
  const guards = exitingGuardsBefore(body, write);
  if (hasAdminAuthorization(handler, inputs) || hasCustomAdminCheck(body, guards, inputs)) return "safe";
  if (allowsOnlyFree(write, guards, inputs) || allowsOnlyDowngrade(guards, inputs)) return "safe";
  if (isDevelopmentOnly(guards)) return "safe";
  if (hasServerToServerCheck(body, handler.ownerFile, project)) return "safe";

  const units = [body, ...getCalledUnits(body, handler.ownerFile, project).map((u) => u.node)];
  const calls = units.flatMap((node) => findAll(node, ts.isCallExpression));
  // Changing the Stripe subscription to the chosen plan bills the user for it.
  if (calls.some((c) => isStripeSdkCall(c) && getCalleeName(c)?.endsWith("subscriptions.update"))) return "safe";

  const hasPaymentCheck = calls.some((c) => {
    const name = getCalleeName(c) ?? "";
    const method = getCalleeMethodName(c) ?? "";
    return (
      isStripeSdkCall(c) ||
      method === "createHmac" ||
      PAYMENT_CALL_RE.test(method) ||
      PAYMENT_PROVIDER_RE.test(name)
    );
  });
  if (hasPaymentCheck || blocksPaidPlansConditionally(guards, inputs)) return "payment";

  const directCalls = [...findAll(body, ts.isCallExpression), ...handler.wrapperCalls];
  if (directCalls.some((c) => PERMISSION_CALL_RE.test(getCalleeMethodName(c) ?? ""))) return "permission";
  return checksPermissionFlag(guards, inputs) ? "permission" : null;
}

export const planFromClientRule: RuleImplementation = {
  id: "billing/plan-from-client",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];
    const seen = new Set<string>();

    for (const parsed of files) {
      if (isStripeWebhookRoute(parsed)) continue;

      for (const handler of getHandlerFunctions(parsed, idx)) {
        const { body } = handler.node;
        if (!body) continue;
        const inputs = collectClientInputs(handler.node, handler.isServerAction);

        for (const call of findAll(body, ts.isCallExpression)) {
          const plan = findPlanWrite(call, body, inputs);
          if (!plan) continue;
          const safeguard = getSafeguard(handler, call, inputs, idx);
          if (safeguard === "safe") continue;

          const finding = safeguard
            ? makeFinding(this.id, handler.ownerFile, plan.node, safeguard === "payment" ? PAYMENT_NOTE : PERMISSION_NOTE, "medium")
            : makeFinding(this.id, handler.ownerFile, plan.node);
          const key = `${finding.file}:${finding.line}`;
          if (seen.has(key)) continue;
          seen.add(key);
          findings.push(finding);
        }
      }
    }

    return findings;
  },
};
