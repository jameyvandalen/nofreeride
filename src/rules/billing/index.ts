import type { RuleImplementation } from "../../core/runner.js";
import { browserWritableCreditsRule } from "./browser-writable-credits.js";
import { clientSuppliedIdRule } from "./client-supplied-id.js";
import { doubleSpendCreditsRule } from "./double-spend-credits.js";
import { priceFromClientRule } from "./price-from-client.js";

export const BILLING_RULES: RuleImplementation[] = [
  priceFromClientRule,
  clientSuppliedIdRule,
  doubleSpendCreditsRule,
  browserWritableCreditsRule,
];
