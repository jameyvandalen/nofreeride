import type { RuleImplementation } from "../../core/runner.js";
import { fulfillFromSuccessUrlRule } from "./fulfill-from-success-url.js";
import { fulfillUnpaidOrderRule } from "./fulfill-unpaid-order.js";
import { webhookBodyParsedRule } from "./webhook-body-parsed.js";
import { webhookDuplicateRiskRule } from "./webhook-duplicate-risk.js";
import { webhookNotVerifiedRule } from "./webhook-not-verified.js";
import { webhookSecretOptionalRule } from "./webhook-secret-optional.js";

export const STRIPE_RULES: RuleImplementation[] = [
  webhookNotVerifiedRule,
  webhookBodyParsedRule,
  webhookSecretOptionalRule,
  webhookDuplicateRiskRule,
  fulfillUnpaidOrderRule,
  fulfillFromSuccessUrlRule,
];
