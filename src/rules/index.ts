import type { RuleImplementation } from "../core/runner.js";
import { API_RULES } from "./api/index.js";
import { BILLING_RULES } from "./billing/index.js";
import { KEY_RULES } from "./keys/index.js";
import { STRIPE_RULES } from "./stripe/index.js";

export const V1_RULE_IMPLEMENTATIONS: RuleImplementation[] = [
  ...STRIPE_RULES,
  ...BILLING_RULES,
  ...API_RULES,
  ...KEY_RULES,
];
