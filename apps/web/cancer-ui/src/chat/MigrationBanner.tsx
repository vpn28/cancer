// MigrationBanner: offers to import localStorage threads into the backend.
import { useState } from "react";
import { api } from "../lib/api";

const LS_THREADS_KEY = "cancer_research_threads";
const LS_DISMISSED_KEY = "cancer_migration_dismissed";

function hasLocalThreads(): boolean {
  try {
    const raw = localStorage.getItem(LS_THREADS_KEY);
    if (!raw) return false;
    const arr = JSON.parse(raw);
    return Array.isArray(arr) && arr.length > 0;
  } catch {
    return false;
  }
}

interface MigrationBannerProps {
  backendAvailable: boolean;
}

export function MigrationBanner({ backendAvailable }: MigrationBannerProps) {
  const [visible, setVisible] = useState<boolean>(() => {
    if (!backendAvailable) return false;
    if (localStorage.getItem(LS_DISMISSED_KEY) === "1") return false;
    return hasLocalThreads();
  });
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!visible) return null;

  const dismiss = () => {
    localStorage.setItem(LS_DISMISSED_KEY, "1");
    setVisible(false);
  };

  const importThreads = async () => {
    setImporting(true);
    setError(null);
    try {
      const raw = localStorage.getItem(LS_THREADS_KEY);
      const localThreads: unknown[] = raw ? (JSON.parse(raw) as unknown[]) : [];
      // Create each thread and import its messages
      for (const lt of localThreads) {
        const thread = lt as {
          id: string;
          title?: string;
          messages?: Array<{
            id: string;
            kind: string;
            timestamp: string;
            text?: string;
            warningText?: string;
            errorText?: string;
            hypothesis?: string;
            [key: string]: unknown;
          }>;
        };
        const created = await api.createThread({ title: thread.title });
        const messages = thread.messages ?? [];
        if (messages.length > 0) {
          const msgPayloads = messages.map((m) => {
            const role =
              m.kind === "user_message"
                ? "user"
                : m.kind === "assistant_message"
                  ? "assistant"
                  : "system";
            const content = m.text ?? m.warningText ?? m.errorText ?? m.hypothesis ?? "";
            const { kind, id: _id, timestamp: _ts, text: _tx, warningText: _wt, errorText: _et, hypothesis: _hy, ...rest } = m;
            const structured_data = Object.keys(rest).length > 0 ? (rest as Record<string, unknown>) : null;
            return { role, kind, content, structured_data } as import("../lib/types").ChatMessageCreate;
          });
          await api.appendMessages(created.id, { messages: msgPayloads });
        }
      }
      localStorage.removeItem(LS_THREADS_KEY);
      localStorage.setItem(LS_DISMISSED_KEY, "1");
      setVisible(false);
      // Reload so the new threads appear from the backend
      window.location.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Import failed");
    } finally {
      setImporting(false);
    }
  };

  return (
    <div
      style={{
        background: "var(--color-bg-elevated, #1e2a3a)",
        border: "1px solid var(--color-border, #334155)",
        borderRadius: "8px",
        padding: "12px 16px",
        margin: "8px",
        display: "flex",
        alignItems: "center",
        gap: "12px",
        flexWrap: "wrap",
      }}
      role="alert"
    >
      <span style={{ flex: 1, fontSize: "0.875rem" }}>
        Local chat history found. Import it into the workspace for persistent storage?
      </span>
      {error && (
        <span style={{ color: "var(--color-error, #f87171)", fontSize: "0.8rem" }}>{error}</span>
      )}
      <button
        onClick={importThreads}
        disabled={importing}
        style={{
          background: "var(--color-accent, #3b82f6)",
          color: "#fff",
          border: "none",
          borderRadius: "6px",
          padding: "6px 14px",
          cursor: importing ? "wait" : "pointer",
          fontSize: "0.85rem",
        }}
      >
        {importing ? "Importing…" : "Import local threads"}
      </button>
      <button
        onClick={dismiss}
        disabled={importing}
        style={{
          background: "transparent",
          color: "var(--color-text-muted, #94a3b8)",
          border: "1px solid var(--color-border, #334155)",
          borderRadius: "6px",
          padding: "6px 10px",
          cursor: "pointer",
          fontSize: "0.85rem",
        }}
      >
        Dismiss
      </button>
    </div>
  );
}
