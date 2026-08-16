import { useState } from "react";
import type { PropsWithChildren } from "react";
import { ChatSidebar } from "./ChatSidebar";

interface ChatAppShellProps extends PropsWithChildren {
  threads: import("../../chat/chatTypes").ResearchThread[];
  activeThreadId: string | null;
  onNewThread: () => void | Promise<void>;
  onSelectThread: (id: string) => void;
  onDeleteThread: (id: string) => void | Promise<void>;
  rightPanel?: React.ReactNode;
}

export function ChatAppShell({
  children,
  threads,
  activeThreadId,
  onNewThread,
  onSelectThread,
  onDeleteThread,
  rightPanel,
}: ChatAppShellProps) {
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [rightOpen, setRightOpen] = useState(true);

  return (
    <div className="chat-shell">
      {/* Mobile sidebar toggle */}
      <button
        className="chat-mobile-toggle"
        onClick={() => setSidebarOpen((v) => !v)}
        aria-label="Toggle sidebar"
      >
        ☰
      </button>

      {/* Left sidebar */}
      <aside className={`chat-sidebar ${sidebarOpen ? "chat-sidebar--open" : "chat-sidebar--closed"}`}>
        <ChatSidebar
          threads={threads}
          activeThreadId={activeThreadId}
          onNewThread={onNewThread}
          onSelectThread={onSelectThread}
          onDeleteThread={onDeleteThread}
          onCollapse={() => setSidebarOpen(false)}
        />
      </aside>

      {/* Main content */}
      <main className="chat-main">{children}</main>

      {/* Right context panel */}
      {rightPanel ? (
        <aside className={`chat-context-panel ${rightOpen ? "chat-context-panel--open" : "chat-context-panel--closed"}`}>
          <button
            className="chat-panel-toggle"
            onClick={() => setRightOpen((v) => !v)}
            aria-label="Toggle context panel"
            title={rightOpen ? "Collapse context" : "Expand context"}
          >
            {rightOpen ? "›" : "‹"}
          </button>
          {rightOpen ? rightPanel : null}
        </aside>
      ) : null}
    </div>
  );
}
