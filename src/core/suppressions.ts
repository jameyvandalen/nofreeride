import type { Finding, SuppressedFinding } from "./types.js";

const FILE_BLOCK_IGNORE_RE = /\/\*\s*nofreeride-ignore-file\s+([a-z0-9/_-]+)(?:\s+--\s*([^*]+))?\s*\*\//gi;
const FILE_LINE_IGNORE_RE = /\/\/\s*nofreeride-ignore-file\s+([a-z0-9/_-]+)(?:\s+--\s*(.+))?$/gim;
const LINE_IGNORE_RE = /\/\/\s*nofreeride-ignore\s+([a-z0-9/_-]+)(?:\s+--\s*(.+))?$/i;

export interface ParsedSuppressions {
  fileIgnores: Map<string, string | undefined>;
  lineIgnores: Map<number, Map<string, string | undefined>>;
}

export function parseSuppressions(sourceText: string): ParsedSuppressions {
  const fileIgnores = new Map<string, string | undefined>();
  const lineIgnores = new Map<number, Map<string, string | undefined>>();

  for (const match of [...sourceText.matchAll(FILE_BLOCK_IGNORE_RE), ...sourceText.matchAll(FILE_LINE_IGNORE_RE)]) {
    const ruleId = match[1]?.trim();
    if (ruleId) {
      fileIgnores.set(ruleId, match[2]?.trim() || undefined);
    }
  }

  const lines = sourceText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const match = (lines[i] ?? "").match(LINE_IGNORE_RE);
    const ruleId = match?.[1]?.trim();
    if (!ruleId) continue;

    const lineNumber = i + 1;
    const entry = lineIgnores.get(lineNumber) ?? new Map<string, string | undefined>();
    entry.set(ruleId, match?.[2]?.trim() || undefined);
    lineIgnores.set(lineNumber, entry);
  }

  return { fileIgnores, lineIgnores };
}

export function applySuppressions(
  findings: Finding[],
  suppressionsByFile: Map<string, ParsedSuppressions>,
): { active: Finding[]; suppressed: SuppressedFinding[] } {
  const active: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];

  for (const finding of findings) {
    const supp = suppressionsByFile.get(finding.file);
    if (!supp) {
      active.push(finding);
      continue;
    }

    if (supp.fileIgnores.has(finding.ruleId)) {
      suppressed.push({
        ruleId: finding.ruleId,
        file: finding.file,
        line: finding.line,
        scope: "file",
        reason: supp.fileIgnores.get(finding.ruleId),
      });
      continue;
    }

    const sameLine = supp.lineIgnores.get(finding.line);
    const prevLine = supp.lineIgnores.get(finding.line - 1);
    if (sameLine?.has(finding.ruleId) || prevLine?.has(finding.ruleId)) {
      suppressed.push({
        ruleId: finding.ruleId,
        file: finding.file,
        line: finding.line,
        scope: "line",
        reason: sameLine?.get(finding.ruleId) ?? prevLine?.get(finding.ruleId),
      });
      continue;
    }

    active.push(finding);
  }

  return { active, suppressed };
}
