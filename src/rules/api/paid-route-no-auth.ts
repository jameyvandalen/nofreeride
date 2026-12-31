import { createProjectIndex, makeFinding, type ProjectIndex } from "../../core/ast.js";
import type { ParsedSourceFile, RuleImplementation } from "../../core/runner.js";
import type { Finding } from "../../core/types.js";
import { getHandlerFunctions } from "../billing/helpers.js";
import {
  checkAuthStatus,
  detectPaidApiCallsWithOneHop,
  isFixedRecipientContactForm,
} from "./helpers.js";
import { hasEnforcedRateLimit, isAccountEmailHandler, rejectsUnknownCallers } from "./paid-route-context.js";

function findBoundaryFileForRoute(routeFile: string, fileSet: Set<string>): string | null {
  const match = routeFile.match(/^(.*?)(?:^|\/)(?:src\/)?app\//);
  const prefix = match?.[1] ? `${match[1]}/` : "";
  const candidates = [
    `${prefix}proxy.ts`,
    `${prefix}proxy.js`,
    `${prefix}src/proxy.ts`,
    `${prefix}src/proxy.js`,
    `${prefix}middleware.ts`,
    `${prefix}middleware.js`,
    `${prefix}src/middleware.ts`,
    `${prefix}src/middleware.js`,
  ];
  return candidates.find((c) => fileSet.has(c)) ?? null;
}

export const paidRouteNoAuthRule: RuleImplementation = {
  id: "api/paid-route-no-auth",
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[] {
    const idx = project ?? createProjectIndex(files);
    const fileSet = new Set(files.map((f) => f.file));
    const findings: Finding[] = [];
    const seen = new Set<string>();

    for (const parsed of files) {
      for (const handler of getHandlerFunctions(parsed, idx)) {
        if (!handler.node.body) continue;

        const targetFile = handler.ownerFile;
        const { directCalls, viaHelperCalls } = detectPaidApiCallsWithOneHop(
          handler.node.body,
          targetFile,
          idx,
        );
        const allPaid = [...directCalls, ...viaHelperCalls];
        const firstPaidCall = allPaid[0];
        if (!firstPaidCall) continue;

        // Plain contact forms sending Resend emails only to a fixed server inbox are exempt.
        if (
          viaHelperCalls.length === 0 &&
          isFixedRecipientContactForm(directCalls, handler.node, handler.isServerAction)
        ) {
          continue;
        }

        const { hasAuth, hasUnknownAuthHint, onlySupabaseGetSession, usesUnverifiedDecode } = checkAuthStatus(
          handler.node.body,
          targetFile,
          idx,
          handler.wrapperCalls,
        );
        if (hasAuth) continue;

        const hasUnknownAuth =
          hasUnknownAuthHint ||
          (!onlySupabaseGetSession &&
            !usesUnverifiedDecode &&
            allPaid.every((p) => rejectsUnknownCallers(handler, p.call, targetFile, idx)));
        const rateLimited = allPaid.every((p) => hasEnforcedRateLimit(handler.node.body!, p.call));
        const accountEmail = isAccountEmailHandler(parsed.file, handler, allPaid);
        const severity = hasUnknownAuth || rateLimited || accountEmail ? "medium" : undefined;
        const notes: string[] = [];
        if (onlySupabaseGetSession) {
          notes.push(
            "Supabase getSession() reads unverified cookies on the server; use getUser() or getClaims() instead.",
          );
        } else if (hasUnknownAuth) {
          notes.push(
            "An unrecognized auth-like helper or wrapper was found; verify it rejects unauthenticated callers.",
          );
        }

        if (rateLimited) {
          notes.push("A rate limit was found, so this may be a public route by design. Make sure the limit is strict enough for what each call costs.");
        }
        if (accountEmail) {
          notes.push("Account and newsletter emails usually can't require a login. Use rate limiting or a CAPTCHA to stop abuse.");
        }

        const boundaryFile = findBoundaryFileForRoute(parsed.file, fileSet);
        if (boundaryFile) {
          notes.push(`${boundaryFile} was found; check whether it protects this route.`);
        }

        const note = notes.length > 0 ? notes.join(" ") : undefined;
        const finding = makeFinding(this.id, targetFile, firstPaidCall.call, note, severity);
        const key = `${finding.file}:${finding.line}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push(finding);
        }
      }
    }

    return findings;
  },
};
