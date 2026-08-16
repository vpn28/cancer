export const BASENAME = import.meta.env.DEV ? "/" : "/ui";

export const NAV_ITEMS = [
  { label: "Dashboard", path: "/" },
  { label: "Artifacts", path: "/artifacts" },
  { label: "Harnesses", path: "/harnesses" },
  { label: "Fuzzing", path: "/fuzzing" },
  { label: "Crashes", path: "/crashes" },
  { label: "Patch Diffs", path: "/diffs" },
  { label: "Reports", path: "/reports" },
  { label: "Agent", path: "/agent" },
  { label: "MCP", path: "/mcp" },
  { label: "Settings", path: "/settings" },
] as const;

export const SAFETY_MESSAGE =
  "Cancer supports only authorized, defensive research workflows. Exploit generation, stealth/evasion, persistence, credential theft, malware deployment, and unauthorized access are blocked.";
