import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";
import ts from "typescript";
import { detectStack } from "../detector/index.js";
import { collectPaidRouteInventory } from "../rules/api/helpers.js";
import { getHandlerFunctions } from "../rules/billing/helpers.js";
import { createProjectIndex, loadTsConfigPaths, type ProjectIndex } from "./ast.js";
import { V1_RULES } from "./rules-meta.js";
import { applySuppressions, type ParsedSuppressions, parseSuppressions } from "./suppressions.js";
import type { Finding, RouteInventoryItem, ScanResult, SkippedFile } from "./types.js";

const ALWAYS_IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist-test",
  ".turbo",
  ".vercel",
]);

const BUILD_OUTPUT_DIRS = new Set(["dist", "build", "coverage"]);

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);

function isNextWorkspaceDir(dir: string): boolean {
  if (
    existsSync(join(dir, "next.config.js")) ||
    existsSync(join(dir, "next.config.mjs")) ||
    existsSync(join(dir, "next.config.ts")) ||
    existsSync(join(dir, "next.config.cjs"))
  ) {
    return true;
  }
  const pkgPath = join(dir, "package.json");
  if (!existsSync(pkgPath)) return false;
  try {
    const raw = JSON.parse(readFileSync(pkgPath, "utf8")) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    return Boolean(raw.dependencies?.next || raw.devDependencies?.next);
  } catch {
    return false;
  }
}

function hasNonNextAppMarker(appDir: string): boolean {
  return (
    existsSync(join(appDir, "package.json")) ||
    existsSync(join(appDir, "build.gradle")) ||
    existsSync(join(appDir, "build.gradle.kts")) ||
    existsSync(join(appDir, "AndroidManifest.xml")) ||
    existsSync(join(appDir, "Cargo.toml")) ||
    existsSync(join(appDir, "Podfile")) ||
    existsSync(join(appDir, "CMakeLists.txt"))
  );
}

// Count `pages/api/**` only when its owning directory is a Next.js workspace or has no `package.json` (avoids flagging Astro `src/pages/api/`).
function isNextPagesApiFile(rootDir: string, relPath: string): boolean {
  const match = /^(?:(.*)\/)?pages\/api\//.exec(relPath);
  if (!match) return false;

  const prefix = match[1] ?? "";
  let ownerDir = rootDir;
  if (prefix) {
    const segments = prefix.split("/");
    const ownerSegments = segments[segments.length - 1] === "src" ? segments.slice(0, -1) : segments;
    ownerDir = ownerSegments.length > 0 ? join(rootDir, ...ownerSegments) : rootDir;
  }

  return isNextWorkspaceDir(ownerDir) || !existsSync(join(ownerDir, "package.json"));
}

// Allow route segments named `build`, `dist`, or `coverage` inside Next.js `app/` or `src/app/` while skipping native/package build dirs like `android/app/build`.
function isInsideNextAppDir(
  rootDir: string,
  currentDir: string,
  rootHasPackageJson: boolean,
  rootIsNext: boolean,
): boolean {
  const relDir = relative(rootDir, currentDir).replaceAll("\\", "/");
  if (!relDir) return false;

  const segments = relDir.split("/");
  for (let i = 0; i < segments.length; i++) {
    if (segments[i] !== "app") continue;

    const appAbsDir = join(rootDir, ...segments.slice(0, i + 1));
    if (hasNonNextAppMarker(appAbsDir)) continue;

    if (i === 0 || (i === 1 && segments[0] === "src")) {
      if (rootIsNext || !rootHasPackageJson) return true;
      continue;
    }

    const wsSegments = segments[i - 1] === "src" ? segments.slice(0, i - 1) : segments.slice(0, i);
    if (isNextWorkspaceDir(join(rootDir, ...wsSegments))) {
      return true;
    }
  }

  return false;
}

export interface ParsedSourceFile {
  file: string;
  text: string;
  sourceFile: ts.SourceFile;
}

export interface RuleImplementation {
  id: string;
  run(files: ParsedSourceFile[], project?: ProjectIndex): Finding[];
}

function collectSourceFiles(rootDir: string, rootHasPackageJson: boolean, rootIsNext: boolean): string[] {
  const results: string[] = [];

  function walkDir(dir: string): void {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (ALWAYS_IGNORED_DIRS.has(entry.name)) continue;
        if (
          BUILD_OUTPUT_DIRS.has(entry.name) &&
          !isInsideNextAppDir(rootDir, dir, rootHasPackageJson, rootIsNext)
        ) {
          continue;
        }
        walkDir(join(dir, entry.name));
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
  const rootIsNext = stack.nextjs || isNextWorkspaceDir(targetDir);
  const filePaths = collectSourceFiles(targetDir, stack.hasPackageJson, rootIsNext);
  const parsedFiles: ParsedSourceFile[] = [];
  const skippedFiles: SkippedFile[] = [];
  const parsedWithErrors: SkippedFile[] = [];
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
      const parseDiagnostics = (
        sourceFile as ts.SourceFile & { parseDiagnostics?: ts.DiagnosticWithLocation[] }
      ).parseDiagnostics;
      if (parseDiagnostics && parseDiagnostics.length > 0) {
        const first = parseDiagnostics[0]!;
        const msg = ts.flattenDiagnosticMessageText(first.messageText, " ");
        const loc =
          first.start !== undefined
            ? ` (line ${sourceFile.getLineAndCharacterOfPosition(first.start).line + 1})`
            : "";
        const extra = parseDiagnostics.length > 1 ? ` (+${parseDiagnostics.length - 1} more)` : "";
        parsedWithErrors.push({ file: relPath, reason: `${msg}${loc}${extra}` });
      }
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

  const pagesApiCount = filePaths.filter((p) =>
    isNextPagesApiFile(targetDir, relative(targetDir, p).replaceAll("\\", "/")),
  ).length;
  const warnings: string[] = [];
  if (pagesApiCount > 0 && stack.nextjs && handlersChecked === 0) {
    warnings.push(
      `Found ${pagesApiCount} file(s) under pages/api/** and 0 App Router handlers or Server Actions were checked (Next.js Pages Router is not scanned in v1).`,
    );
  } else if (pagesApiCount > 0) {
    warnings.push(
      `Found ${pagesApiCount} file(s) under pages/api/** (Next.js Pages Router is not scanned in v1).`,
    );
  } else if (stack.nextjs && handlersChecked === 0) {
    warnings.push(
      "Next.js was detected, but 0 App Router handlers or Server Actions were checked (Pages Router is not scanned in v1).",
    );
  }
  if (parsedWithErrors.length > 0) {
    warnings.push(
      `${parsedWithErrors.length} file(s) parsed with syntax errors; findings in those files may be incomplete.`,
    );
  }

  return {
    targetDir,
    stack,
    findings: active,
    suppressed,
    warnings,
    routeInventory,
    coverage: {
      filesScanned: parsedFiles.length,
      handlersChecked,
      rulesExecuted: rules.length,
      skippedFiles,
      parsedWithErrors,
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
