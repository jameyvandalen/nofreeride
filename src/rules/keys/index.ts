import type { RuleImplementation } from "../../core/runner.js";
import { secretExposedToClientRule } from "./secret-exposed-to-client.js";

export const KEY_RULES: RuleImplementation[] = [secretExposedToClientRule];
