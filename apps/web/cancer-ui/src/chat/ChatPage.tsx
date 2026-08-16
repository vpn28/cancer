import { useCallback } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ChatAppShell } from "../app/layout/ChatAppShell";
import { ContextPanel } from "../app/layout/ContextPanel";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";
import { useChatStore } from "./chatStore";
import type { AnyMessage, ResearchThread } from "./chatTypes";
import { ChatThread } from "./ChatThread";
import { MigrationBanner } from "./MigrationBanner";

export function ChatPage() {
  const navigate = useNavigate();
  const { threadId } = useParams<{ threadId?: string }>();
  const { threads, backendAvailable, createThread, deleteThread, setActiveArtifact, addMessage, updateMessage } = useChatStore();
  const summary = useApi(() => api.getSummary(), []);

  const activeThread: ResearchThread | undefined = threadId
    ? threads.find((t) => t.id === threadId)
    : undefined;

  const handleNewThread = useCallback(async () => {
    const t = await createThread();
    navigate(`/chat/${t.id}`);
  }, [createThread, navigate]);

  const handleSelectThread = useCallback(
    (id: string) => navigate(`/chat/${id}`),
    [navigate],
  );

  const handleDeleteThread = useCallback(
    async (id: string) => {
      await deleteThread(id);
      if (threadId === id) navigate("/chat");
    },
    [deleteThread, navigate, threadId],
  );

  const handleAddMessage = useCallback(
    (tid: string, msg: AnyMessage) => addMessage(tid, msg),
    [addMessage],
  );

  const handleUpdateMessage = useCallback(
    (tid: string, msgId: string, patch: Partial<AnyMessage>) => updateMessage(tid, msgId, patch),
    [updateMessage],
  );

  const handleSetActiveArtifact = useCallback(
    (tid: string, artifactId: string) => setActiveArtifact(tid, artifactId),
    [setActiveArtifact],
  );

  const contextPanel = (
    <ContextPanel
      summary={summary.data}
      loading={summary.loading}
      activeArtifactId={activeThread?.active_artifact_id}
    />
  );

  return (
    <ChatAppShell
      threads={threads}
      activeThreadId={threadId ?? null}
      onNewThread={handleNewThread}
      onSelectThread={handleSelectThread}
      onDeleteThread={handleDeleteThread}
      rightPanel={contextPanel}
    >
      <MigrationBanner backendAvailable={backendAvailable} />
      {activeThread ? (
        <ChatThread
          thread={activeThread}
          onAddMessage={handleAddMessage}
          onUpdateMessage={handleUpdateMessage}
          onSetActiveArtifact={handleSetActiveArtifact}
        />
      ) : (
        <ChatLanding onNewThread={handleNewThread} />
      )}
    </ChatAppShell>
  );
}

function ChatLanding({ onNewThread }: { onNewThread: () => void }) {
  return (
    <div className="chat-landing">
      <div className="welcome-header">
        <span className="welcome-icon">♋</span>
        <h1 className="welcome-title">Cancer</h1>
        <p className="welcome-tagline">From binary to evidence-backed vulnerability insight.</p>
      </div>
      <p className="chat-landing-desc">
        Select a research thread from the sidebar or start a new one.
      </p>
      <button className="chat-new-thread-btn" onClick={onNewThread}>
        + Start New Research Thread
      </button>
    </div>
  );
}
