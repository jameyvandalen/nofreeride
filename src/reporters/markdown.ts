import type { ScanResult } from "../core/types.js";
import { formatFindingsSummary, sortFindingsBySeverity } from "./summary.js";

export function formatMarkdown(result: ScanResult): string {
  const lines: string[] = [];
  lines.push("# nofreeride Report");
  lines.push("");
  lines.push(`- **Files scanned:** ${result.coverage.filesScanned}`);
  lines.push(`- **Handlers / Server Actions checked:** ${result.coverage.handlersChecked}`);
  lines.push(`- **Active rules:** ${result.coverage.rulesExecuted}`);
  lines.push(`- **Findings:** ${result.findings.length}`);
  lines.push(`- **Suppressed via ignore comments:** ${result.suppressed.length}`);
  lines.push("");

  if (result.findings.length === 0) {
    lines.push("No findings reported by active static rules. *This does not mean your app is secure.*");
    for (const warning of result.warnings) {
      lines.push("");
      lines.push(`> Warning: ${warning}`);
    }
  } else {
    const sortedFindings = sortFindingsBySeverity(result.findings);
    lines.push(formatFindingsSummary(sortedFindings));
    for (const warning of result.warnings) {
      lines.push("");
      lines.push(`> Warning: ${warning}`);
    }
    lines.push("");
    for (const f of sortedFindings) {
      lines.push(`## [${f.severity.toUpperCase()}] ${f.title}`);
      lines.push(`- **Rule:** \`${f.ruleId}\``);
      lines.push(`- **File:** \`${f.file}:${f.line}:${f.column}\``);
      lines.push(`- **Risk:** ${f.risk}`);
      lines.push(`- **Fix:** ${f.fix}`);
      if (f.note) {
        lines.push(`- **Note:** ${f.note}`);
      }
      lines.push("");
    }
  }

  if (result.suppressed.length > 0) {
    lines.push("");
    lines.push("## Suppressed Findings");
    for (const s of result.suppressed) {
      const why = s.reason ? ` (${s.reason})` : "";
      lines.push(`- \`${s.ruleId}\` @ \`${s.file}:${s.line}\`${why}`);
    }
  }

  if (result.routeInventory.length > 0) {
    lines.push("");
    lines.push("## Paid API Route Inventory");
    lines.push("*Rate limits enforced in a WAF, provider dashboard, or credit layer cannot be verified statically.*");
    lines.push("");
    for (const route of result.routeInventory) {
      lines.push(`- \`${route.file}\` (${route.providers.join(", ")})`);
    }
  }

  lines.push("");
  lines.push("## Not Scanned");
  for (const item of result.coverage.notChecked) {
    lines.push(`- ${item}`);
  }

  if (result.coverage.skippedFiles.length > 0) {
    lines.push("");
    lines.push("## Skipped Files");
    for (const s of result.coverage.skippedFiles) {
      lines.push(`- \`${s.file}\`: ${s.reason}`);
    }
  }

  if (result.coverage.parsedWithErrors.length > 0) {
    lines.push("");
    lines.push("## Parsed with Errors");
    for (const s of result.coverage.parsedWithErrors) {
      lines.push(`- \`${s.file}\`: ${s.reason}`);
    }
  }

  lines.push("");
  lines.push(
    "> Tip: Enable hard spend limits where supported (for example, OpenAI supports org/project hard limits; brief propagation delay applies) and keep prepaid/low auto-reload caps on other paid APIs.",
  );

  return lines.join("\n");
}
