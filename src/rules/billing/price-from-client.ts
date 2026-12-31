import ts from "typescript";
import {
  createProjectIndex,
  findAll,
  getCalleeMethodName,
  getCalleeName,
  makeFinding,
  type ProjectIndex,
} from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { isStripeWebhookRoute } from "../stripe/helpers.js";
import { DONATION_NOTE, isDonationAmount, isInsideMetadata } from "./donation-context.js";
import {
  collectClientInputs,
  findObjectPropertyAssignments,
  getClientFieldName,
  getHandlerFunctions,
  hasAdminAuthorization,
  QUANTITY_FIELD_RE,
  unwrapExpr,
} from "./helpers.js";

const STRIPE_AMOUNT_PROPS = new Set([
  "amount",
  "unit_amount",
  "unit_amount_decimal",
  "amount_off",
  "percent_off",
  "discount",
  "discounts",
]);

const DB_CREDIT_PROPS = new Set([
  "credits",
  "balance",
  "credit_balance",
  "creditBalance",
  "credits_remaining",
  "creditsRemaining",
  "credit_amount",
  "creditAmount",
  "amount",
  "discount",
]);

const CREDIT_INCREMENT_PROPS = new Set([
  "credits",
  "balance",
  "credit_balance",
  "creditBalance",
  "credits_remaining",
  "creditsRemaining",
  "credit_amount",
  "creditAmount",
]);

const SEPARATE_PLAN_OR_CREDIT_META = new Set(["credits", "creditAmount", "credit_amount", "plan", "tier"]);

// Whole word billing/credit tables only (deliberately excludes generic `user`, `profile`, `order`, `expense` and plain bookkeeping `credit_amount`).
const DB_CREDIT_TABLE_RE =
  /\b(credits?|credit_?balance|creditBalance|credits?_?remaining|credit_?amount\b\s*:\s*\{\s*increment|credit_?ledger|creditLedger|wallets?|billing|subscriptions?|topups?|entitlements?)\b/i;

function isStripeCheckoutOrPaymentCall(call: ts.CallExpression): boolean {
  const name = getCalleeName(call);
  if (!name) return false;
  return (
    name.endsWith("checkout.sessions.create") ||
    name.endsWith("paymentIntents.create") ||
    name.endsWith("coupons.create")
  );
}

function isDbCreditWrite(call: ts.CallExpression): boolean {
  const method = getCalleeMethodName(call);
  if (
    method !== "insert" &&
    method !== "update" &&
    method !== "upsert" &&
    method !== "create" &&
    method !== "set" &&
    method !== "rpc"
  ) {
    return false;
  }
  const text = call.getText();
  return DB_CREDIT_TABLE_RE.test(text);
}

function collectCheckoutProps(
  call: ts.CallExpression,
  fnBody: ts.Node,
): { name: string; value: ts.Expression; node: ts.ObjectLiteralElementLike }[] {
  const props = findObjectPropertyAssignments(call);
  const extraProps = [...props];

  // Follow local variables passed to `line_items` / `discounts`, including `for...of` `.push(...)`.
  for (const prop of props) {
    if (prop.name !== "line_items" && prop.name !== "discounts") continue;
    if (!ts.isIdentifier(prop.value)) continue;
    const varName = prop.value.text;

    for (const decl of findAll(fnBody, ts.isVariableDeclaration)) {
      if (ts.isIdentifier(decl.name) && decl.name.text === varName && decl.initializer) {
        extraProps.push(...findObjectPropertyAssignments(decl.initializer));
      }
    }

    for (const bodyCall of findAll(fnBody, ts.isCallExpression)) {
      if (
        ts.isPropertyAccessExpression(bodyCall.expression) &&
        bodyCall.expression.name.text === "push" &&
        ts.isIdentifier(bodyCall.expression.expression) &&
        bodyCall.expression.expression.text === varName
      ) {
        for (const arg of bodyCall.arguments) {
          extraProps.push(...findObjectPropertyAssignments(arg));
        }
      }
    }
  }

  return extraProps;
}

export const priceFromClientRule: RuleImplementation = {
  id: "billing/price-from-client",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const findings: Finding[] = [];
    const seen = new Set<string>();

    for (const parsed of files) {
      if (isStripeWebhookRoute(parsed)) continue;

      for (const handler of getHandlerFunctions(parsed, idx)) {
        if (!handler.node.body) continue;
        const inputs = collectClientInputs(handler.node, handler.isServerAction);
        if (!inputs.reqParamName && inputs.rootObjects.size === 0 && inputs.varsByName.size === 0) continue;
        if (hasAdminAuthorization(handler, inputs)) continue;

        const targetFile = handler.ownerFile;
        const report = (node: ts.Node, isDonation = false): void => {
          const f = isDonation
            ? makeFinding(this.id, targetFile, node, DONATION_NOTE, "medium")
            : makeFinding(this.id, targetFile, node);
          const key = `${f.file}:${f.line}:${f.column}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push(f);
          }
        };

        const calls = findAll(handler.node.body, ts.isCallExpression);
        for (const call of calls) {
          if (isStripeCheckoutOrPaymentCall(call)) {
            const props = collectCheckoutProps(call, handler.node.body);
            const clientAmounts: typeof props = [];
            let hasClientPriceId = false;
            let separateClientGrantNode: ts.Node | null = null;

            for (const prop of props) {
              const clientField = getClientFieldName(prop.value, inputs);
              if (!clientField || QUANTITY_FIELD_RE.test(clientField)) continue;

              if (STRIPE_AMOUNT_PROPS.has(prop.name)) {
                clientAmounts.push(prop);
              } else if (prop.name === "price" && /price/i.test(clientField)) {
                hasClientPriceId = true;
              } else if (SEPARATE_PLAN_OR_CREDIT_META.has(prop.name)) {
                separateClientGrantNode = prop.node;
              }
            }

            const [firstAmount] = clientAmounts;
            if (firstAmount) {
              // An amount repeated in `metadata` is not what gets charged
              const charged = clientAmounts.filter((p) => !isInsideMetadata(p, call));
              const product = (charged.length > 0 ? charged : clientAmounts).find(
                (p) => !isDonationAmount(p, call, props, parsed.file, handler),
              );
              report(product && product !== charged[0] ? product.node : firstAmount.node, !product);
            } else if (hasClientPriceId && separateClientGrantNode) {
              report(separateClientGrantNode);
            }
            continue;
          }

          if (isDbCreditWrite(call)) {
            const props = findObjectPropertyAssignments(call);
            for (const prop of props) {
              if (!DB_CREDIT_PROPS.has(prop.name)) continue;

              const unwrappedValue = unwrapExpr(prop.value);
              if (CREDIT_INCREMENT_PROPS.has(prop.name) && ts.isObjectLiteralExpression(unwrappedValue)) {
                let flaggedIncrement = false;
                for (const sub of unwrappedValue.properties) {
                  let incExpr: ts.Expression | null = null;
                  if (
                    ts.isPropertyAssignment(sub) &&
                    ((ts.isIdentifier(sub.name) && sub.name.text === "increment") ||
                      (ts.isStringLiteral(sub.name) && sub.name.text === "increment"))
                  ) {
                    incExpr = sub.initializer;
                  } else if (ts.isShorthandPropertyAssignment(sub) && sub.name.text === "increment") {
                    incExpr = sub.name;
                  }
                  if (incExpr && getClientFieldName(incExpr, inputs)) {
                    report(prop.node);
                    flaggedIncrement = true;
                    break;
                  }
                }
                if (flaggedIncrement) break;
              }

              const clientField = getClientFieldName(prop.value, inputs);
              if (!clientField) continue;
              if (/(amount|price|credit|balance|discount)/i.test(clientField)) {
                report(prop.node);
                break;
              }
            }
          }
        }
      }
    }

    return findings;
  },
};
