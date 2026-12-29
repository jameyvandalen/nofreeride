import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";
import ts from "typescript";
import { detectStack } from "../detector/index.js";
import { collectPaidRouteInventory } from "../rules/api/helpers.js";
import { getHandlerFunctions } from "../rules/billing/helpers.js";
import { createProjectIndex, loadTsConfigPaths, type ProjectIndex } from "./ast.js";
import { V1_RULES } from "./rules-meta.js";
import { applySuppressions, type ParsedSuppressions, parseSuppressions } from "./suppressions.js";
import type { Finding, RouteInventoryItem, ScanResult, SkippedFile } from "./types.js";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "dist-test",
  "build",
  "coverage",
  ".turbo",
  ".vercel",
]);

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);

export interface ParsedSourceFile {
  file: string;
  text: string;
  sourceFile: ts.SourceFile;
}

export interface RuleImplementation {
  id: string;
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[];
}

function collectSourceFiles(rootDir: string): string[] {
  const results: string[] = [];

  function walkDir(dir: string): void {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walkDir(join(dir, entry.name));
        }
        continue;
      }
      if (!entry.isFile()) continue;
      if (CODE_EXTENSIONS.has(extname(entry.name))) {
        results.push(join(dir, entry.name));
      }
    }
  }

  walkDir(rootDir);
  return results.sort();
}

function toScriptKind(filePath: string): ts.ScriptKind {
  const ext = extname(filePath);
  if (ext === ".tsx") return ts.ScriptKind.TSX;
  if (ext === ".jsx") return ts.ScriptKind.JSX;
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

export function scanProject(targetDir: string, rules: RuleImplementation[] = []): ScanResult {
  const stats = statSync(targetDir);
  if (!stats.isDirectory()) {
    throw new Error(`Target path is not a directory: ${targetDir}`);
  }

  const stack = detectStack(targetDir);
  const aliases = loadTsConfigPaths(targetDir);
  const filePaths = collectSourceFiles(targetDir);
  const parsedFiles: ParsedSourceFile[] = [];
  const skippedFiles: SkippedFile[] = [];
  const suppressionsByFile = new Map<string, ParsedSuppressions>();

  for (const absolutePath of filePaths) {
    const relPath = relative(targetDir, absolutePath).replaceAll("\\", "/");
    try {
      const text = readFileSync(absolutePath, "utf8");
      const sourceFile = ts.createSourceFile(
        relPath,
        text,
        ts.ScriptTarget.Latest,
        true,
        toScriptKind(absolutePath),
      );
      parsedFiles.push({ file: relPath, text, sourceFile });
      suppressionsByFile.set(relPath, parseSuppressions(text));
    } catch (err) {
      skippedFiles.push({
        file: relPath,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const project = createProjectIndex(parsedFiles, aliases);

  let handlersChecked = 0;
  for (const pf of parsedFiles) {
    try {
      handlersChecked += getHandlerFunctions(pf, project).length;
    } catch (err) {
      skippedFiles.push({
        file: pf.file,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const rawFindings: Finding[] = [];
  for (const rule of rules) {
    try {
      rawFindings.push(...rule.run(parsedFiles, project));
    } catch (err) {
      // Fallback per-file if a single file caused an error inside a rule.
      for (const pf of parsedFiles) {
        try {
          rawFindings.push(...rule.run([pf], project));
        } catch (fileErr) {
          skippedFiles.push({
            file: pf.file,
            reason: `${rule.id}: ${fileErr instanceof Error ? fileErr.message : String(fileErr)}`,
          });
        }
      }
      if (parsedFiles.length === 0) {
        skippedFiles.push({
          file: "(project)",
          reason: `${rule.id}: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }
  }

  const { active, suppressed } = applySuppressions(rawFindings, suppressionsByFile);
  let routeInventory: RouteInventoryItem[] = [];
  try {
    routeInventory = collectPaidRouteInventory(parsedFiles, project);
  } catch {
    routeInventory = [];
  }

  return {
    targetDir,
    stack,
    findings: active,
    suppressed,
    routeInventory,
    coverage: {
      filesScanned: parsedFiles.length,
      handlersChecked,
      rulesExecuted: rules.length,
      skippedFiles,
      checked: [
        `${parsedFiles.length} JS/TS source file(s) parsed locally`,
        `${handlersChecked} App Router handler(s) / Server Action(s) checked`,
        `${rules.length} of ${V1_RULES.length} v1 rule(s) active`,
      ],
      notChecked: [
        "Next.js Pages Router routes (pages/api/**)",
        "Supabase Row-Level Security (RLS) policies and database grants",
        "WAF / CDN / edge rate limits (e.g., Cloudflare, Vercel)",
        "Provider dashboard settings and spend caps",
        "Deep multi-hop wrappers beyond direct imports and barrels",
      ],
    },
  };
}
