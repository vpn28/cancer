// Chat type definitions for Cancer research threads.

export type ToolStatus = "pending" | "running" | "completed" | "failed" | "blocked";
export type ApprovalStatus = "pending" | "approved" | "rejected";

export type MessageKind =
  | "user_message"
  | "assistant_message"
  | "tool_call"
  | "approval_request"
  | "safety_warning"
  | "evidence_summary"
  | "error";

export interface LinkedObject {
  type: "artifact" | "analysis" | "function" | "harness" | "campaign" | "crash" | "report" | "diff";
  id: string;
  label: string;
  path?: string;
}

export interface BaseMessage {
  id: string;
  kind: MessageKind;
  timestamp: string;
}

export interface UserMessage extends BaseMessage {
  kind: "user_message";
  text: string;
}

export interface AssistantMessage extends BaseMessage {
  kind: "assistant_message";
  text: string;
}

export interface ToolCallMessage extends BaseMessage {
  kind: "tool_call";
  toolName: string;
  status: ToolStatus;
  inputSummary: string;
  outputSummary?: string;
  linkedObjects?: LinkedObject[];
  rawOutput?: unknown;
}

export interface ApprovalRequestMessage extends BaseMessage {
  kind: "approval_request";
  actionName: string;
  actionSummary: string;
  safetyNote: string;
  affectedObject?: string;
  approvalStatus: ApprovalStatus;
  /** Pending intent to execute on approval — not persisted to localStorage */
  pendingIntent?: string;
}

export interface SafetyWarningMessage extends BaseMessage {
  kind: "safety_warning";
  warningText: string;
  safeAlternatives: string[];
}

export interface EvidenceSummaryMessage extends BaseMessage {
  kind: "evidence_summary";
  hypothesis: string;
  evidence: string[];
  missingEvidence: string[];
  confidence: string;
  safeNextSteps: string[];
  rawText?: string;
}

export interface ErrorMessage extends BaseMessage {
  kind: "error";
  errorText: string;
}

export type AnyMessage =
  | UserMessage
  | AssistantMessage
  | ToolCallMessage
  | ApprovalRequestMessage
  | SafetyWarningMessage
  | EvidenceSummaryMessage
  | ErrorMessage;

export interface ResearchThread {
  id: string;
  title: string;
  created_at: string;
  updated_at: string;
  active_artifact_id?: string;
  messages: AnyMessage[];
}
