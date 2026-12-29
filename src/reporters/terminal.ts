import type { ScanResult, Severity } from "../core/types.js";
import { formatFindingsSummary, sortFindingsBySeverity } from "./summary.js";

const useColor =
  Boolean(process.stdout.isTTY) && !process.env.NO_COLOR && process.env.TERM !== "dumb";

const paint = (code: string, text: string): string =>
  useColor ? `\x1b[${code}m${text}\x1b[0m` : text;

const severityLabel = (severity: Severity): string => {
  switch (severity) {
    case "critical":
      return paint("1;31", "CRITICAL");
    case "high":
      return paint("31", "HIGH");
    case "medium":
      return paint("33", "MEDIUM");
    case "info":
      return paint("36", "INFO");
  }
};

export function formatTerminal(result: ScanResult): string {
  const lines: string[] = [];

  const detected =
    result.stack.providers.length > 0 || result.stack.nextjs
      ? [
          ...(result.stack.nextjs ? ["Next.js"] : []),
          ...(result.stack.nextBoundaryFile ? [`(${result.stack.nextBoundaryFile})`] : []),
          ...result.stack.providers,
        ].join(", ")
      : "No supported v1 providers detected in package.json";

  lines.push(`${paint("1", "nofreeride")} (local money-logic check)`);
  lines.push(`Detected: ${detected}`);
  lines.push("");

  if (result.findings.length === 0) {
    lines.push(paint("32", "0 findings reported by active static rules."));
    lines.push("Note: 0 findings does not mean your app is secure.");
    for (const warning of result.warnings) {
      lines.push(paint("33", `Warning: ${warning}`));
    }
  } else {
    const sortedFindings = sortFindingsBySeverity(result.findings);
    lines.push(paint("1", formatFindingsSummary(sortedFindings)));
    for (const warning of result.warnings) {
      lines.push(paint("33", `Warning: ${warning}`));
    }
    lines.push("");
    for (const f of sortedFindings) {
      lines.push(`✖ ${severityLabel(f.severity)}  ${paint("1", f.title)}`);
      lines.push(`  Rule: ${f.ruleId}`);
      lines.push(`  File: ${f.file}:${f.line}:${f.column}`);
      lines.push(`  Risk: ${f.risk}`);
      lines.push(`  Fix:  ${f.fix}`);
      if (f.note) {
        lines.push(`  Note: ${f.note}`);
      }
      lines.push("");
    }
  }

  lines.push("");
  lines.push(`Suppressed: ${result.suppressed.length} finding(s) via nofreeride-ignore`);
  for (const s of result.suppressed) {
    const why = s.reason ? ` (${s.reason})` : "";
    lines.push(`  - ${s.ruleId} @ ${s.file}:${s.line}${why}`);
  }

  if (result.routeInventory.length > 0) {
    lines.push("");
    lines.push(paint("1", "Paid API route inventory (rate limits not verified statically):"));
    for (const route of result.routeInventory) {
      lines.push(`  - ${route.file} (${route.providers.join(", ")})`);
    }
  }

  lines.push("");
  lines.push(paint("1", "Scanned:"));
  for (const item of result.coverage.checked) {
    lines.push(`  - ${item}`);
  }
  lines.push(paint("1", "Not scanned:"));
  for (const item of result.coverage.notChecked) {
    lines.push(`  - ${item}`);
  }
  if (result.coverage.skippedFiles.length > 0) {
    lines.push(paint("33", `Skipped (${result.coverage.skippedFiles.length} file(s)):`));
    for (const s of result.coverage.skippedFiles) {
      lines.push(`  - ${s.file}: ${s.reason}`);
    }
  }
  if (result.coverage.parsedWithErrors.length > 0) {
    lines.push(paint("33", `Parsed with errors (${result.coverage.parsedWithErrors.length} file(s)):`));
    for (const s of result.coverage.parsedWithErrors) {
      lines.push(`  - ${s.file}: ${s.reason}`);
    }
  }

  lines.push("");
  lines.push(
    "Spend tip: Enable hard spend limits where supported (for example, OpenAI supports org/project hard limits; brief propagation delay applies) and keep prepaid or low auto-reload caps on other paid APIs.",
  );

  return lines.join("\n");
}
