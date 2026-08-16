import { useState } from "react";
import { Link } from "react-router-dom";
import type { ResearchThread } from "../../chat/chatTypes";

interface ChatSidebarProps {
  threads: ResearchThread[];
  activeThreadId: string | null;
  onNewThread: () => void;
  onSelectThread: (id: string) => void;
  onDeleteThread: (id: string) => void;
  onCollapse: () => void;
}

function formatRelative(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function ChatSidebar({
  threads,
  activeThreadId,
  onNewThread,
  onSelectThread,
  onDeleteThread,
}: ChatSidebarProps) {
  const [search, setSearch] = useState("");

  const visible = search
    ? threads.filter((t) => t.title.toLowerCase().includes(search.toLowerCase()))
    : threads;

  return (
    <div className="chat-sidebar-inner">
      {/* Brand */}
      <div className="chat-brand">
        <span className="chat-brand-icon">♋</span>
        <div className="chat-brand-text">
          <span className="chat-brand-name">Cancer</span>
          <span className="chat-brand-tagline">Binary Research Cockpit</span>
        </div>
      </div>

      {/* New thread */}
      <button className="chat-new-thread-btn" onClick={onNewThread}>
        + New Research Thread
      </button>

      {/* Search */}
      <div className="chat-search-wrap">
        <input
          className="chat-search-input"
          type="search"
          placeholder="Search threads…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      {/* Thread list */}
      <nav className="chat-thread-list">
        {visible.length === 0 ? (
          <p className="chat-thread-empty">No threads yet. Start a new one above.</p>
        ) : (
          visible.map((t) => (
            <div
              key={t.id}
              className={`chat-thread-item ${t.id === activeThreadId ? "chat-thread-item--active" : ""}`}
              onClick={() => onSelectThread(t.id)}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => e.key === "Enter" && onSelectThread(t.id)}
            >
              <span className="chat-thread-title">{t.title}</span>
              <div className="chat-thread-meta">
                <span className="chat-thread-time">{formatRelative(t.updated_at)}</span>
                <button
                  className="chat-thread-delete"
                  onClick={(e) => {
                    e.stopPropagation();
                    onDeleteThread(t.id);
                  }}
                  aria-label="Delete thread"
                  title="Delete"
                >
                  ✕
                </button>
              </div>
            </div>
          ))
        )}
      </nav>

      {/* Shortcuts */}
      <div className="chat-sidebar-shortcuts">
        <Link to="/artifacts" className="chat-shortcut-link">Artifacts</Link>
        <Link to="/reports" className="chat-shortcut-link">Reports</Link>
        <Link to="/diffs" className="chat-shortcut-link">Patch Diffs</Link>
        <Link to="/settings" className="chat-shortcut-link">Settings</Link>
      </div>

      {/* Footer */}
      <div className="chat-sidebar-footer">
        <span className="chat-sidebar-footer-text">Cancer · Defensive Research Only</span>
      </div>
    </div>
  );
}
