import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { DetectedStack } from "../core/types.js";

function readPackageDeps(targetDir: string): { found: boolean; deps: Set<string> } {
  const pkgPath = join(targetDir, "package.json");
  if (!existsSync(pkgPath)) {
    return { found: false, deps: new Set() };
  }

  try {
    const raw = JSON.parse(readFileSync(pkgPath, "utf8")) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    return {
      found: true,
      deps: new Set([...Object.keys(raw.dependencies ?? {}), ...Object.keys(raw.devDependencies ?? {})]),
    };
  } catch {
    return { found: true, deps: new Set() };
  }
}

function findNextBoundaryFile(targetDir: string): "proxy.ts" | "middleware.ts" | null {
  const proxyFiles = ["proxy.ts", "proxy.js", "src/proxy.ts", "src/proxy.js"];
  if (proxyFiles.some((file) => existsSync(join(targetDir, file)))) return "proxy.ts";

  const middlewareFiles = ["middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"];
  if (middlewareFiles.some((file) => existsSync(join(targetDir, file)))) return "middleware.ts";

  return null;
}

export function detectStack(targetDir: string): DetectedStack {
  const { found, deps } = readPackageDeps(targetDir);
  const depList = [...deps];

  const nextjs = deps.has("next");
  const nextBoundaryFile = findNextBoundaryFile(targetDir);
  const stripe = deps.has("stripe");
  const supabase = depList.some((d) => d.startsWith("@supabase/"));
  const vercelAiSdk = deps.has("ai") || depList.some((d) => d.startsWith("@ai-sdk/"));
  const openai = deps.has("openai");
  const anthropic = deps.has("@anthropic-ai/sdk");
  const resend = deps.has("resend");

  const providers: string[] = [];
  if (stripe) providers.push("Stripe");
  if (supabase) providers.push("Supabase");
  if (vercelAiSdk) providers.push("Vercel AI SDK");
  if (openai) providers.push("OpenAI");
  if (anthropic) providers.push("Anthropic");
  if (resend) providers.push("Resend");

  return {
    hasPackageJson: found,
    nextjs,
    nextBoundaryFile,
    stripe,
    supabase,
    vercelAiSdk,
    openai,
    anthropic,
    resend,
    providers,
  };
}
