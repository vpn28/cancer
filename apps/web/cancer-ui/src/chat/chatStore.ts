// Backend-persisted research thread store (Phase 16).
// Falls back to localStorage when the API is unavailable.
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import type { AnyMessage, ResearchThread } from "./chatTypes";

// ---------------------------------------------------------------------------
// localStorage keys / helpers (fallback)
// ---------------------------------------------------------------------------

const STORAGE_KEY = "cancer_research_threads";
const MAX_THREADS = 50;

function loadLocalThreads(): ResearchThread[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? (JSON.parse(raw) as ResearchThread[]) : [];
  } catch {
    return [];
  }
}

function saveLocalThreads(threads: ResearchThread[]): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(threads.slice(0, MAX_THREADS)));
  } catch {
    // quota exceeded — silently ignore
  }
}

export function newId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
}

// ---------------------------------------------------------------------------
// Map between local AnyMessage shape and backend ChatMessageRead
// ---------------------------------------------------------------------------

function serializeMessage(msg: AnyMessage): { role: string; kind: string; content: string; structured_data: Record<string, unknown> | null } {
  const role = msg.kind === "user_message" ? "user" : "assistant";
  let content = "";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const m = msg as any;
  if (m.text) content = m.text;
  else if (m.warningText) content = m.warningText;
  else if (m.errorText) content = m.errorText;
  else if (m.hypothesis) content = m.hypothesis;

  // Store extra shape in structured_data so the full message can be rehydrated
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const { kind: _k, id: _i, timestamp: _t, ...rest } = m as Record<string, unknown>;
  const structured_data = Object.keys(rest).length > 0 ? (rest as Record<string, unknown>) : null;
  return { role, kind: msg.kind, content, structured_data };
}

// ---------------------------------------------------------------------------
// useChatStore
// ---------------------------------------------------------------------------

export function useChatStore() {
  const [threads, setThreads] = useState<ResearchThread[]>([]);
  const [backendAvailable, setBackendAvailable] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const backendRef = useRef(false);

  // On mount: load from backend; fall back to localStorage
  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const serverThreads = await api.listThreads();
        if (cancelled) return;
        // For each thread, load its messages from the backend and reconstruct local shape
        const hydrated: ResearchThread[] = await Promise.all(
          serverThreads.map(async (t) => {
            let messages: AnyMessage[] = [];
            try {
              const msgs = await api.listMessages(t.id);
              messages = msgs.map((m) => {
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                const sd = (m.structured_data ?? {}) as Record<string, any>;
                return {
                  id: m.id,
                  kind: m.kind,
                  timestamp: m.created_at,
                  ...sd,
                } as AnyMessage;
              });
            } catch {
              // message load failure — continue with empty messages
            }
            return {
              id: t.id,
              title: t.title,
              created_at: t.created_at,
              updated_at: t.updated_at,
              active_artifact_id: t.active_artifact_id ?? undefined,
              messages,
            } as ResearchThread;
          }),
        );
        if (cancelled) return;
        backendRef.current = true;
        setBackendAvailable(true);
        setThreads(hydrated);
        // Keep localStorage in sync as write-through cache
        saveLocalThreads(hydrated);
      } catch {
        if (cancelled) return;
        // Backend unavailable — use localStorage
        backendRef.current = false;
        setBackendAvailable(false);
        setThreads(loadLocalThreads());
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => { cancelled = true; };
  }, []);

  const persist = useCallback((next: ResearchThread[]): void => {
    setThreads(next);
    saveLocalThreads(next);
  }, []);

  const createThread = useCallback(
    async (title?: string): Promise<ResearchThread> => {
      if (backendRef.current) {
        const serverThread = await api.createThread(title ? { title } : {});
        const t: ResearchThread = {
          id: serverThread.id,
          title: serverThread.title,
          created_at: serverThread.created_at,
          updated_at: serverThread.updated_at,
          active_artifact_id: serverThread.active_artifact_id ?? undefined,
          messages: [],
        };
        const next = [t, ...threads];
        persist(next);
        return t;
      }
      // Offline fallback
      const t: ResearchThread = {
        id: newId("thread"),
        title: title ?? "New Research Thread",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        messages: [],
      };
      persist([t, ...threads]);
      return t;
    },
    [threads, persist],
  );

  const deleteThread = useCallback(
    async (id: string) => {
      if (backendRef.current) {
        try { await api.deleteThread(id); } catch { /* best effort */ }
      }
      persist(threads.filter((t) => t.id !== id));
    },
    [threads, persist],
  );

  const setActiveArtifact = useCallback(
    async (threadId: string, artifactId: string) => {
      if (backendRef.current) {
        try { await api.updateThread(threadId, { active_artifact_id: artifactId }); } catch { /* best effort */ }
      }
      persist(
        threads.map((t) =>
          t.id === threadId ? { ...t, active_artifact_id: artifactId, updated_at: new Date().toISOString() } : t,
        ),
      );
    },
    [threads, persist],
  );

  const addMessage = useCallback(
    async (threadId: string, message: AnyMessage) => {
      if (backendRef.current) {
        try {
          const { role, kind, content, structured_data } = serializeMessage(message);
          await api.addMessage(threadId, {
            role: role as import("../lib/types").MessageRole,
            kind: kind as import("../lib/types").MessageKind,
            content,
            structured_data,
          });
        } catch { /* best effort — message still stored in local state */ }
      }
      persist(
        threads.map((t) => {
          if (t.id !== threadId) return t;
          const title =
            message.kind === "user_message" && t.title === "New Research Thread"
              ? ((message as { text: string }).text ?? "").slice(0, 48)
              : t.title;
          return {
            ...t,
            title,
            updated_at: new Date().toISOString(),
            messages: [...t.messages, message],
          };
        }),
      );
    },
    [threads, persist],
  );

  const updateMessage = useCallback(
    (threadId: string, messageId: string, patch: Partial<AnyMessage>) => {
      persist(
        threads.map((t) => {
          if (t.id !== threadId) return t;
          return {
            ...t,
            updated_at: new Date().toISOString(),
            messages: t.messages.map((m) =>
              m.id === messageId ? ({ ...m, ...patch } as AnyMessage) : m,
            ) as AnyMessage[],
          };
        }),
      );
    },
    [threads, persist],
  );

  return {
    threads,
    loading,
    backendAvailable,
    createThread,
    deleteThread,
    setActiveArtifact,
    addMessage,
    updateMessage,
  };
}
