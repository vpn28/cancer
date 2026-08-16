import { Link } from "react-router-dom";
import type {
  AnyMessage,
  ApprovalRequestMessage,
  AssistantMessage,
  ErrorMessage,
  EvidenceSummaryMessage,
  SafetyWarningMessage,
  ToolCallMessage,
  UserMessage,
} from "./chatTypes";

interface MessageBubbleProps {
  message: AnyMessage;
  onApprove?: (messageId: string) => void;
  onReject?: (messageId: string) => void;
}

export function MessageBubble({ message, onApprove, onReject }: MessageBubbleProps) {
  switch (message.kind) {
    case "user_message":
      return <UserBubble message={message as UserMessage} />;
    case "assistant_message":
      return <AssistantBubble message={message as AssistantMessage} />;
    case "tool_call":
      return <ToolCard message={message as ToolCallMessage} />;
    case "approval_request":
      return (
        <ApprovalCard
          message={message as ApprovalRequestMessage}
          onApprove={onApprove}
          onReject={onReject}
        />
      );
    case "safety_warning":
      return <SafetyCard message={message as SafetyWarningMessage} />;
    case "evidence_summary":
      return <EvidenceCard message={message as EvidenceSummaryMessage} />;
    case "error":
      return <ErrorCard message={message as ErrorMessage} />;
    default:
      return null;
  }
}

// ─── User bubble ───────────────────────────────────────────────────────────
function UserBubble({ message }: { message: UserMessage }) {
  return (
    <div className="msg-row msg-row--user">
      <div className="msg-bubble msg-bubble--user">
        <p className="msg-text">{message.text}</p>
      </div>
    </div>
  );
}

// ─── Assistant bubble ───────────────────────────────────────────────────────
function AssistantBubble({ message }: { message: AssistantMessage }) {
  return (
    <div className="msg-row msg-row--assistant">
      <div className="msg-avatar">♋</div>
      <div className="msg-bubble msg-bubble--assistant">
        <p className="msg-text">{message.text}</p>
      </div>
    </div>
  );
}

// ─── Tool card ──────────────────────────────────────────────────────────────
function ToolCard({ message }: { message: ToolCallMessage }) {
  const statusClass = {
    pending: "tool-status--pending",
    running: "tool-status--running",
    completed: "tool-status--completed",
    failed: "tool-status--failed",
    blocked: "tool-status--blocked",
  }[message.status];

  const statusIcon: Record<string, string> = {
    pending: "⏳",
    running: "◌",
    completed: "✓",
    failed: "✗",
    blocked: "⊘",
  };

  const isRunning = message.status === "running";

  return (
    <div className="msg-row msg-row--tool">
      <div className="tool-card">
        <div className="tool-card-header">
          <span className="tool-card-icon">⚙</span>
          <span className="tool-card-name">{message.toolName}</span>
          <span className={`tool-status ${statusClass}`}>
            <span className={isRunning ? "spin" : ""}>{statusIcon[message.status]}</span>
            {" "}{message.status}
          </span>
        </div>
        <div className="tool-card-body">
          <div className="tool-card-row">
            <span className="tool-card-label">Input</span>
            <span className="tool-card-value">{message.inputSummary}</span>
          </div>
          {message.outputSummary && (
            <div className="tool-card-row">
              <span className="tool-card-label">Output</span>
              <span className="tool-card-value">{message.outputSummary}</span>
            </div>
          )}
          {message.linkedObjects && message.linkedObjects.length > 0 && (
            <div className="tool-card-links">
              {message.linkedObjects.map((obj) => (
                <Link key={obj.id} to={obj.path ?? "/"} className="tool-card-link">
                  {obj.label}
                </Link>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── Approval card ──────────────────────────────────────────────────────────
function ApprovalCard({
  message,
  onApprove,
  onReject,
}: {
  message: ApprovalRequestMessage;
  onApprove?: (id: string) => void;
  onReject?: (id: string) => void;
}) {
  const isPending = message.approvalStatus === "pending";

  return (
    <div className="msg-row msg-row--approval">
      <div className="approval-card">
        <div className="approval-card-header">
          <span className="approval-icon">⚠</span>
          <span className="approval-title">Approval Required: {message.actionName}</span>
        </div>
        <p className="approval-summary">{message.actionSummary}</p>
        {message.affectedObject && (
          <p className="approval-object">
            <span className="approval-label">Affected: </span>
            <code>{message.affectedObject}</code>
          </p>
        )}
        <p className="approval-safety">{message.safetyNote}</p>
        {isPending ? (
          <div className="approval-actions">
            <button
              className="approval-btn approval-btn--approve"
              onClick={() => onApprove?.(message.id)}
            >
              Approve
            </button>
            <button
              className="approval-btn approval-btn--reject"
              onClick={() => onReject?.(message.id)}
            >
              Reject
            </button>
          </div>
        ) : (
          <div className={`approval-verdict approval-verdict--${message.approvalStatus}`}>
            {message.approvalStatus === "approved" ? "✓ Approved" : "✗ Rejected"}
          </div>
        )}
      </div>
    </div>
  );
}

// ─── Safety warning ──────────────────────────────────────────────────────────
function SafetyCard({ message }: { message: SafetyWarningMessage }) {
  return (
    <div className="msg-row msg-row--safety">
      <div className="safety-card">
        <div className="safety-card-header">
          <span className="safety-icon">⊘</span>
          <span className="safety-title">Request Blocked</span>
        </div>
        <p className="safety-text">{message.warningText}</p>
        {message.safeAlternatives.length > 0 && (
          <div className="safety-alternatives">
            <p className="safety-alt-label">Safe alternatives:</p>
            <ul className="safety-alt-list">
              {message.safeAlternatives.map((alt) => (
                <li key={alt}>{alt}</li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}

// ─── Evidence summary ─────────────────────────────────────────────────────
function EvidenceCard({ message }: { message: EvidenceSummaryMessage }) {
  return (
    <div className="msg-row msg-row--evidence">
      <div className="evidence-card">
        <div className="evidence-card-header">
          <span className="evidence-icon">🔬</span>
          <span className="evidence-title">Evidence-First Analysis</span>
        </div>
        <div className="evidence-card-body">
          <EvidenceSection label="Hypothesis" text={message.hypothesis} />
          <EvidenceList label="Evidence" items={message.evidence} />
          <EvidenceList label="Missing Evidence" items={message.missingEvidence} />
          <EvidenceSection label="Confidence" text={message.confidence} />
          <EvidenceList label="Safe Next Steps" items={message.safeNextSteps} />
        </div>
        {message.rawText && (
          <details className="evidence-raw">
            <summary>Raw LLM note</summary>
            <pre>{message.rawText}</pre>
          </details>
        )}
      </div>
    </div>
  );
}

function EvidenceSection({ label, text }: { label: string; text: string }) {
  return (
    <div className="evidence-section">
      <span className="evidence-label">{label}</span>
      <p className="evidence-text">{text || "—"}</p>
    </div>
  );
}

function EvidenceList({ label, items }: { label: string; items: string[] }) {
  return (
    <div className="evidence-section">
      <span className="evidence-label">{label}</span>
      {items.length ? (
        <ul className="evidence-list">
          {items.map((item, i) => (
            <li key={i}>{item}</li>
          ))}
        </ul>
      ) : (
        <p className="evidence-text">—</p>
      )}
    </div>
  );
}

// ─── Error card ──────────────────────────────────────────────────────────────
function ErrorCard({ message }: { message: ErrorMessage }) {
  return (
    <div className="msg-row msg-row--error">
      <div className="error-card">
        <span className="error-icon">✗</span>
        <span className="error-text">{message.errorText}</span>
      </div>
    </div>
  );
}
