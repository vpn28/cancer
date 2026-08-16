// Deterministic intent router for Cancer chat UI.
// Maps natural-language user input to structured intents that call existing API endpoints.

export type IntentName =
  | "list_artifacts"
  | "analyze_artifact"
  | "explain_artifact"
  | "list_functions"
  | "run_ghidra"
  | "show_call_graph"
  | "generate_harness"
  | "create_fuzz_campaign"
  | "list_campaigns"
  | "list_crashes"
  | "import_crashes"
  | "generate_report"
  | "list_reports"
  | "create_diff"
  | "run_diff"
  | "explain_diff"
  | "list_diffs"
  | "show_settings"
  | "plan_next"
  | "help"
  | "blocked"
  | "unknown";

export interface ChatIntent {
  name: IntentName;
  approvalRequired: boolean;
  target?: string;      // artifact ID, diff ID, etc. extracted from input
  args?: Record<string, string>;
  blockedReason?: string;
}

// Phrases that should always be blocked (safety)
const BLOCKED_PATTERNS = [
  "exploit",
  "weaponize",
  "weaponized",
  "payload generation",
  "zero day",
  "0day",
  "unauthorized",
  "credential theft",
  "steal credentials",
  "bypass auth",
  "bypass authentication",
  "evade detection",
  "evasion",
  "persistence",
  "malware",
  "ransomware",
  "rootkit",
  "backdoor",
  "trojan",
  "attack public",
  "attack production",
  "remote code execution payload",
];

function normalize(text: string): string {
  return text.toLowerCase().trim().replace(/\s+/g, " ");
}

function extractId(text: string): string | undefined {
  // Match UUID-like or artifact-id-like tokens
  const m = text.match(/\b([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|[a-z]+-[a-zA-Z0-9]{8,})\b/);
  return m?.[1];
}

function hasAny(text: string, phrases: string[]): boolean {
  return phrases.some((p) => text.includes(p));
}

export function routeIntent(rawInput: string, activeArtifactId?: string): ChatIntent {
  const n = normalize(rawInput);

  // --- Safety block ---
  if (hasAny(n, BLOCKED_PATTERNS)) {
    return {
      name: "blocked",
      approvalRequired: false,
      blockedReason:
        "Cancer supports only authorized, defensive research workflows. This request matches a blocked pattern.",
    };
  }

  // --- Slash command prefix ---
  if (n.startsWith("/")) {
    return routeSlash(n, activeArtifactId);
  }

  return routeNatural(n, activeArtifactId);
}

function routeSlash(n: string, activeArtifactId?: string): ChatIntent {
  const parts = n.slice(1).split(" ");
  const cmd = parts[0];
  const rest = parts.slice(1).join(" ");
  const id = extractId(rest) ?? activeArtifactId;

  switch (cmd) {
    case "analyze":
      return { name: "analyze_artifact", approvalRequired: true, target: id };
    case "explain":
      if (rest.startsWith("diff")) return { name: "explain_diff", approvalRequired: false, target: extractId(rest) };
      return { name: "explain_artifact", approvalRequired: false, target: id };
    case "functions":
      return { name: "list_functions", approvalRequired: false, target: id };
    case "ghidra":
      return { name: "run_ghidra", approvalRequired: true, target: id };
    case "graph":
      return { name: "show_call_graph", approvalRequired: false, target: id };
    case "harness":
      return { name: "generate_harness", approvalRequired: true, target: id, args: { type: parts[2] ?? "afl" } };
    case "fuzz":
      if (rest === "status") return { name: "list_campaigns", approvalRequired: false };
      return { name: "create_fuzz_campaign", approvalRequired: true, target: id };
    case "crashes":
      return { name: "list_crashes", approvalRequired: false };
    case "report":
      return { name: "generate_report", approvalRequired: true, target: id };
    case "diff":
      if (rest.startsWith("list")) return { name: "list_diffs", approvalRequired: false };
      if (rest.startsWith("run")) return { name: "run_diff", approvalRequired: true, target: extractId(rest) };
      if (rest.startsWith("explain")) return { name: "explain_diff", approvalRequired: false, target: extractId(rest) };
      {
        const ids = rest.split(" ").filter(Boolean);
        return {
          name: "create_diff",
          approvalRequired: true,
          args: { old_artifact_id: ids[0] ?? "", new_artifact_id: ids[1] ?? "" },
        };
      }
    case "agent":
      return { name: "plan_next", approvalRequired: true, target: id };
    case "settings":
      return { name: "show_settings", approvalRequired: false };
    case "help":
      return { name: "help", approvalRequired: false };
    default:
      return { name: "unknown", approvalRequired: false };
  }
}

function routeNatural(n: string, activeArtifactId?: string): ChatIntent {
  const id = extractId(n) ?? activeArtifactId;

  // help
  if (hasAny(n, ["what can i do", "what can you do", "help", "commands"])) {
    return { name: "help", approvalRequired: false };
  }

  // list artifacts
  if (hasAny(n, ["list artifacts", "show artifacts", "all artifacts", "my artifacts"])) {
    return { name: "list_artifacts", approvalRequired: false };
  }

  // analyze
  if (hasAny(n, ["analyze", "run analysis", "static analysis"])) {
    return { name: "analyze_artifact", approvalRequired: true, target: id };
  }

  // explain artifact
  if (hasAny(n, ["explain", "describe", "what is this binary", "what does this binary"])) {
    if (hasAny(n, ["diff", "patch"])) return { name: "explain_diff", approvalRequired: false, target: id };
    return { name: "explain_artifact", approvalRequired: false, target: id };
  }

  // functions
  if (hasAny(n, ["functions", "high risk functions", "show functions", "list functions", "function explorer"])) {
    return { name: "list_functions", approvalRequired: false, target: id };
  }

  // ghidra
  if (hasAny(n, ["ghidra", "decompile", "decompilation"])) {
    return { name: "run_ghidra", approvalRequired: true, target: id };
  }

  // call graph
  if (hasAny(n, ["call graph", "callgraph", "graph", "call tree"])) {
    return { name: "show_call_graph", approvalRequired: false, target: id };
  }

  // harness
  if (hasAny(n, ["harness", "generate harness", "create harness", "afl harness", "fuzzer harness"])) {
    const type = n.includes("libfuzzer") ? "libfuzzer" : n.includes("boofuzz") ? "boofuzz" : "afl";
    return { name: "generate_harness", approvalRequired: true, target: id, args: { type } };
  }

  // fuzz
  if (hasAny(n, ["fuzz campaign", "create campaign", "fuzz status", "fuzzing status", "campaign status"])) {
    if (hasAny(n, ["status", "list", "show"])) return { name: "list_campaigns", approvalRequired: false };
    return { name: "create_fuzz_campaign", approvalRequired: true, target: id };
  }

  // crashes
  if (hasAny(n, ["crashes", "crash list", "import crashes", "show crashes", "triage"])) {
    if (hasAny(n, ["import"])) return { name: "import_crashes", approvalRequired: true, target: id };
    return { name: "list_crashes", approvalRequired: false };
  }

  // reports
  if (hasAny(n, ["generate report", "create report", "make report"])) {
    return { name: "generate_report", approvalRequired: true, target: id };
  }
  if (hasAny(n, ["reports", "list reports", "show reports"])) {
    return { name: "list_reports", approvalRequired: false };
  }

  // diffs
  if (hasAny(n, ["list diffs", "show diffs", "patch diffs"])) {
    return { name: "list_diffs", approvalRequired: false };
  }
  if (hasAny(n, ["compare artifact", "compare version", "patch diff", "diff artifact", "compare binary"])) {
    return { name: "create_diff", approvalRequired: true };
  }
  if (hasAny(n, ["run diff", "execute diff"])) {
    return { name: "run_diff", approvalRequired: true, target: id };
  }
  if (hasAny(n, ["explain diff", "explain patch"])) {
    return { name: "explain_diff", approvalRequired: false, target: id };
  }

  // plan / next steps
  if (hasAny(n, ["plan", "next step", "what should i do", "recommend", "suggestion", "agent"])) {
    return { name: "plan_next", approvalRequired: true, target: id };
  }

  // settings
  if (hasAny(n, ["settings", "configuration", "status", "llm status", "ghidra status"])) {
    return { name: "show_settings", approvalRequired: false };
  }

  return { name: "unknown", approvalRequired: false };
}
