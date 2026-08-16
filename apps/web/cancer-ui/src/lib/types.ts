export interface HealthResponse {
  status: string;
  service: string;
  version?: string | null;
}

export interface SettingsRead {
  app_name: string;
  version?: string | null;
  workspace_root: string;
  database_url: string;
  api_base_url: string;
  llm_provider: string;
  llm_model: string;
  llm_base_url: string;
  log_level: string;
  available_tools: Record<string, boolean>;
  ghidra_enabled: boolean;
  ghidra_home?: string | null;
  ghidra_configured: boolean;
}

export interface ArtifactRead {
  id: string;
  project_id: string;
  filename: string;
  original_path: string;
  workspace_path: string;
  size_bytes: number;
  sha256: string;
  sha1: string;
  md5: string;
  detected_type: string;
  created_at: string;
}

export interface AnalysisResultRead {
  id: string;
  artifact_id: string;
  analyzer_version: string;
  status: string;
  file_format: string;
  architecture: string;
  platform: string;
  sections: string[];
  hardening: Record<string, string>;
  imports: string[];
  strings: string[];
  suspicious_apis: string[];
  interesting_strings: string[];
  warnings: string[];
  created_at: string;
}

export interface FunctionRead {
  id: string;
  artifact_id: string;
  name: string;
  address: string;
  size_bytes: number;
  calls: string[];
  referenced_strings: string[];
  suspicious_indicators: string[];
  risk_score: number;
  source: string;
  decompiled_path?: string | null;
  decompiled_preview?: string | null;
  callers: string[];
  callees: string[];
  xrefs_from: string[];
  xrefs_to: string[];
  ghidra_status: string;
  ghidra_warnings: string[];
  created_at: string;
}

export interface FunctionCollectionRead {
  artifact_id: string;
  items: FunctionRead[];
  warnings: string[];
}

export interface LLMNoteRead {
  id: string;
  object_type: string;
  object_id: string;
  prompt_type: string;
  input_hash: string;
  hypothesis: string;
  evidence: string[];
  missing_evidence: string[];
  confidence: string;
  safe_next_steps: string[];
  raw_response: string;
  created_at: string;
  rendered_text: string;
}

export interface HarnessRead {
  id: string;
  artifact_id: string;
  harness_type: "file" | "stdin" | "afl" | "libfuzzer" | "boofuzz";
  path: string;
  readme_path: string;
  status: string;
  created_at: string;
  source_text?: string | null;
  readme_text?: string | null;
  build_script_text?: string | null;
}

export interface HarnessCollectionRead {
  artifact_id: string;
  items: HarnessRead[];
  warnings: string[];
}

export interface FuzzCampaignRead {
  id: string;
  artifact_id: string;
  harness_id: string;
  engine: "afl++" | "libfuzzer" | "boofuzz";
  corpus_path: string;
  output_path: string;
  log_path: string;
  status: "created" | "running" | "stopped" | "completed" | "failed";
  pid?: number | null;
  execs_per_second: number;
  crashes: number;
  hangs: number;
  timeout_seconds: number;
  created_at: string;
  updated_at: string;
  log_excerpt?: string | null;
}

export interface FuzzCampaignCollectionRead {
  items: FuzzCampaignRead[];
  warnings: string[];
}

export interface CrashRead {
  id: string;
  campaign_id: string;
  input_path: string;
  input_sha256: string;
  crash_kind: "crash" | "hang";
  signal: string;
  stack_trace: string;
  stack_hash: string;
  dedup_group: string;
  reproducible: boolean;
  suspected_type: string;
  severity_hint: "low" | "medium" | "high" | "unknown";
  repro_command?: string | null;
  notes: string;
  created_at: string;
  updated_at: string;
  log_excerpt?: string | null;
}

export interface CrashCollectionRead {
  items: CrashRead[];
  warnings: string[];
}

export interface ReportRead {
  id: string;
  finding_id?: string | null;
  artifact_id?: string | null;
  crash_id?: string | null;
  format: "markdown" | "html";
  path: string;
  title: string;
  created_at: string;
  updated_at: string;
  markdown_text?: string | null;
  html_text?: string | null;
}

export interface ReportCollectionRead {
  items: ReportRead[];
  warnings: string[];
}

export interface AgentStepRead {
  id: string;
  plan_id: string;
  order: number;
  tool_name: string;
  description: string;
  status: string;
  requires_approval: boolean;
  approval_state: string;
  input: Record<string, unknown>;
  output: Record<string, unknown>;
  error: string;
  log_entries: string[];
  created_at: string;
  updated_at: string;
}

export interface AgentPlanListItemRead {
  id: string;
  artifact_id: string;
  status: string;
  objective: string;
  summary: string;
  created_at: string;
  updated_at: string;
  step_count: number;
  completed_step_count: number;
  waiting_step_count: number;
  blocked_step_count: number;
}

export interface AgentPlanRead extends AgentPlanListItemRead {
  steps: AgentStepRead[];
}

export interface AgentPlanCollectionRead {
  items: AgentPlanListItemRead[];
  warnings: string[];
}

export interface GhidraStatusRead {
  enabled: boolean;
  configured: boolean;
  available: boolean;
  ghidra_home?: string | null;
  headless_path?: string | null;
  timeout_seconds: number;
  warnings: string[];
}

// ------------------------------------------------------------------
// Call graph + xrefs
// ------------------------------------------------------------------

export interface CallGraphNode {
  id: string;
  name: string;
  address?: string;
  risk_score?: number;
  source?: "basic" | "rabin2" | "ghidra";
  has_decompiled?: boolean;
  suspicious_indicators?: string[];
}

export interface CallGraphEdge {
  source: string;
  target: string;
  kind: "call" | "xref";
}

export interface CallGraphRead {
  artifact_id: string;
  nodes: CallGraphNode[];
  edges: CallGraphEdge[];
  warnings: string[];
  source: string;
}

export interface XrefRecord {
  source: string;
  target: string;
  kind: string;
}

export interface XrefsRead {
  artifact_id: string;
  xrefs: XrefRecord[];
  warnings: string[];
  source: string;
}

export type DiffStatus = 'created' | 'running' | 'completed' | 'failed';
export type DiffChangeType = 'changed' | 'added' | 'removed' | 'unchanged';

export interface ChangedFunctionRead {
  old_function_id: string | null;
  new_function_id: string | null;
  old_name: string;
  new_name: string;
  old_address: string;
  new_address: string;
  similarity_score: number;
  change_type: DiffChangeType;
  old_risk_score: number;
  new_risk_score: number;
  risk_delta: number;
  changed_calls: string[];
  changed_strings: string[];
  old_decompiled_preview: string | null;
  new_decompiled_preview: string | null;
  evidence: string[];
  root_cause_candidate_score: number;
}

export interface PatchDiffRead {
  id: string;
  old_artifact_id: string;
  new_artifact_id: string;
  status: DiffStatus;
  changed_function_count: number;
  added_function_count: number;
  removed_function_count: number;
  unchanged_function_count: number;
  changed_functions: Record<string, unknown>[];
  changed_strings: string[];
  added_strings: string[];
  removed_strings: string[];
  changed_imports: string[];
  added_imports: string[];
  removed_imports: string[];
  risk_delta: number;
  root_cause_candidates: Record<string, unknown>[];
  summary: string;
  llm_note_id: string | null;
  report_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface PatchDiffCollectionRead {
  items: PatchDiffRead[];
  warnings: string[];
}

// ------------------------------------------------------------------
// UI summary (chat context panel)
// ------------------------------------------------------------------

export interface UISummaryRead {
  version?: string | null;
  workspace: string;
  artifact_count: number;
  crash_count: number;
  report_count: number;
  diff_count: number;
  latest_artifact?: ArtifactRead | null;
}

// ------------------------------------------------------------------
// Chat persistence (Phase 16)
// ------------------------------------------------------------------

export type ThreadStatus = "active" | "archived";
export type MessageRole = "user" | "assistant" | "system" | "tool";
export type MessageKind =
  | "user_message"
  | "assistant_message"
  | "tool_call"
  | "tool_result"
  | "approval_request"
  | "safety_warning"
  | "evidence_summary"
  | "error";
export type ToolRecordStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "blocked"
  | "approval_required";

export interface ResearchThreadCreate {
  title?: string | null;
  active_artifact_id?: string | null;
}

export interface ResearchThreadRead {
  id: string;
  title: string;
  status: ThreadStatus;
  active_artifact_id?: string | null;
  active_diff_id?: string | null;
  active_report_id?: string | null;
  active_agent_plan_id?: string | null;
  summary?: string | null;
  created_at: string;
  updated_at: string;
  message_count: number;
}

export interface ResearchThreadUpdate {
  title?: string | null;
  summary?: string | null;
  active_artifact_id?: string | null;
  active_diff_id?: string | null;
  active_report_id?: string | null;
  active_agent_plan_id?: string | null;
}

export interface ChatMessageCreate {
  role: MessageRole;
  kind: MessageKind;
  content?: string;
  structured_data?: Record<string, unknown> | null;
  linked_object_type?: string | null;
  linked_object_id?: string | null;
}

export interface ChatMessageRead {
  id: string;
  thread_id: string;
  role: MessageRole;
  kind: MessageKind;
  content: string;
  structured_data?: Record<string, unknown> | null;
  linked_object_type?: string | null;
  linked_object_id?: string | null;
  created_at: string;
}

export interface ToolExecutionRecordCreate {
  tool_name: string;
  input?: Record<string, unknown>;
  message_id?: string | null;
  approval_required?: boolean;
}

export interface ToolExecutionRecordRead {
  id: string;
  thread_id: string;
  message_id?: string | null;
  tool_name: string;
  status: ToolRecordStatus;
  approval_required: boolean;
  input: Record<string, unknown>;
  output?: Record<string, unknown> | null;
  error?: string | null;
  linked_object_type?: string | null;
  linked_object_id?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ToolExecutionRecordUpdate {
  status?: ToolRecordStatus | null;
  output?: Record<string, unknown> | null;
  error?: string | null;
  linked_object_type?: string | null;
  linked_object_id?: string | null;
  message_id?: string | null;
}

export interface ThreadAppendRequest {
  messages: ChatMessageCreate[];
}
