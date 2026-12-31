import ts from "typescript";
import { getCalleeName, getStringLiteral } from "../../core/ast.js";
import { type DiscoveredHandler, findObjectPropertyAssignments, unwrapExpr } from "./helpers.js";

type ObjectProp = ReturnType<typeof findObjectPropertyAssignments>[number];

export const DONATION_NOTE =
  "This looks like a donation or tip where the visitor chooses the amount. If it unlocks anything, base that on the amount actually paid.";

const DONATION_WORDS = new Set(["donate", "donation", "donations", "tip"]);
const METADATA_TYPE_RE = /^(type|kind|purpose|payment_?type|purchase_?type)$/i;
// `Donation to Shelter`, `Monthly donation` or `Tip for Sam` but not `Donation T-shirt`
const DONATION_NAME_RE = /(\bdonation|^\W*tip)(\s*$|\s+(to|for)\b|\s*[:|/\u2013\u2014-])/i;
// A donation that also carries credits or a plan is a purchase
const PURCHASE_KEY_RE = /credit|plan|tier|discount|percent_off|amount_off/i;

function hasDonationWord(name: string): boolean {
  return name
    .replace(/([a-z])([A-Z])/g, "$1-$2")
    .toLowerCase()
    .split(/[^a-z]+/)
    .some((word) => DONATION_WORDS.has(word));
}

function isDonationName(value: ts.Expression): boolean {
  const u = unwrapExpr(value);
  const text = ts.isTemplateExpression(u)
    ? u.head.text + u.templateSpans.map((span) => `x${span.literal.text}`).join("")
    : getStringLiteral(u);
  return text !== null && DONATION_NAME_RE.test(text);
}

function isInsideProp(node: ts.Node, parentName: string, root: ts.Node): ts.Node | null {
  for (let current = node.parent; current && current !== root; current = current.parent) {
    if (ts.isPropertyAssignment(current) && current.name.getText() === parentName) return current;
  }
  return null;
}

export function isInsideMetadata(prop: ObjectProp, call: ts.CallExpression): boolean {
  return isInsideProp(prop.node, "metadata", call) !== null;
}

function isDonationRoute(routeFile: string, handler: DiscoveredHandler): boolean {
  const routePath = /(?:^|\/)app\/(.*)\/route\.[jt]sx?$/.exec(routeFile)?.[1] ?? "";
  // `tips` only counts as a full path segment since `betting-tips` or `tips-credits` can be sold
  return hasDonationWord(routePath) || routePath.split("/").includes("tips") || hasDonationWord(handler.name);
}

// Visitors are meant to choose the amount of a donation or tip
export function isDonationAmount(
  amount: ObjectProp,
  call: ts.CallExpression,
  props: ObjectProp[],
  routeFile: string,
  handler: DiscoveredHandler,
): boolean {
  if (props.some((p) => PURCHASE_KEY_RE.test(p.name))) return false;
  if (isDonationRoute(routeFile, handler)) return true;

  const isDonationSession = findObjectPropertyAssignments(call).some((p) => {
    const text = getStringLiteral(unwrapExpr(p.value));
    if (p.name === "submit_type") return text === "donate";
    return text !== null && METADATA_TYPE_RE.test(p.name) && isInsideMetadata(p, call) && hasDonationWord(text);
  });
  if (isDonationSession) return true;

  // Other line items in the same checkout can still be normal products
  const priceData = isInsideProp(amount.node, "price_data", call);
  if (priceData) return findObjectPropertyAssignments(priceData).some((p) => p.name === "name" && isDonationName(p.value));

  return (
    (getCalleeName(call) ?? "").endsWith("paymentIntents.create") &&
    props.some((p) => p.name === "description" && isDonationName(p.value))
  );
}
