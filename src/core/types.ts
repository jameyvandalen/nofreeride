export type Severity = "critical" | "high" | "medium" | "info";
export type FailOnSeverity = "critical" | "high" | "medium" | "none";
export type RuleCategory = "webhook" | "fulfillment" | "billing-logic" | "paid-api" | "keys";
export type OutputFormat = "terminal" | "md" | "json";

export interface RuleMeta {
  id: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  group: "Webhooks" | "Fulfillment" | "Billing" | "Paid API" | "Keys";
  risk: string;
  fix: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  file: string;
  line: number;
  column: number;
  risk: string;
  fix: string;
  note?: string;
}

export interface SuppressedFinding {
  ruleId: string;
  file: string;
  line: number;
  scope: "line" | "file";
  reason?: string;
}

export interface RouteInventoryItem {
  file: string;
  providers: string[];
}

export interface DetectedStack {
  hasPackageJson: boolean;
  nextjs: boolean;
  nextBoundaryFile: "proxy.ts" | "middleware.ts" | null;
  stripe: boolean;
  supabase: boolean;
  vercelAiSdk: boolean;
  openai: boolean;
  anthropic: boolean;
  resend: boolean;
  providers: string[];
}

export interface SkippedFile {
  file: string;
  reason: string;
}

export interface ScanCoverage {
  filesScanned: number;
  handlersChecked: number;
  rulesExecuted: number;
  skippedFiles: SkippedFile[];
  parsedWithErrors: SkippedFile[];
  checked: string[];
  notChecked: string[];
}

export interface ScanResult {
  targetDir: string;
  stack: DetectedStack;
  findings: Finding[];
  suppressed: SuppressedFinding[];
  warnings: string[];
  routeInventory: RouteInventoryItem[];
  coverage: ScanCoverage;
}
