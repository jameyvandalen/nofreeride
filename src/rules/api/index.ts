import type { RuleImplementation } from "../../core/runner.js";
import { clientChosenModelRule } from "./client-chosen-model.js";
import { openEmailRelayRule } from "./open-email-relay.js";
import { paidRouteNoAuthRule } from "./paid-route-no-auth.js";

export const API_RULES: RuleImplementation[] = [
  paidRouteNoAuthRule,
  clientChosenModelRule,
  openEmailRelayRule,
];
