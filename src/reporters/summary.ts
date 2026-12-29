import type { Finding, Severity } from "../core/types.js";

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  info: 3,
};

const SEVERITY_DISPLAY_ORDER: Severity[] = ["critical", "high", "medium", "info"];

export function sortFindingsBySeverity(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}

export function formatFindingsSummary(findings: Finding[]): string {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  const breakdown = SEVERITY_DISPLAY_ORDER.filter((sev) => counts[sev] > 0)
    .map((sev) => `${counts[sev]} ${sev}`)
    .join(", ");
  const noun = findings.length === 1 ? "issue" : "issues";
  return `Found ${findings.length} ${noun}: ${breakdown}`;
}
