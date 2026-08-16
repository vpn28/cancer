import { Link } from "react-router-dom";
import type { UISummaryRead } from "../../lib/types";

interface ContextPanelProps {
  summary: UISummaryRead | null;
  activeArtifactId?: string;
  loading?: boolean;
}

export function ContextPanel({ summary, activeArtifactId, loading }: ContextPanelProps) {
  return (
    <div className="context-panel">
      <h2 className="context-panel-title">Workspace Context</h2>

      {loading && <p className="context-panel-loading">Loading…</p>}

      {summary && (
        <>
          {/* Active artifact */}
          <div className="context-card">
            <div className="context-card-label">Active Artifact</div>
            {activeArtifactId ? (
              <div className="context-card-value">
                <Link to={`/artifacts/${activeArtifactId}`} className="context-link">
                  {activeArtifactId.slice(0, 12)}…
                </Link>
              </div>
            ) : summary.latest_artifact ? (
              <div className="context-card-value">
                <Link to={`/artifacts/${summary.latest_artifact.id}`} className="context-link">
                  {summary.latest_artifact.filename}
                </Link>
                <span className="context-card-hint">latest ingested</span>
              </div>
            ) : (
              <div className="context-card-value context-card-value--muted">None ingested yet</div>
            )}
          </div>

          {/* Stats grid */}
          <div className="context-stats">
            <ContextStat label="Artifacts" value={summary.artifact_count} path="/artifacts" />
            <ContextStat label="Crashes" value={summary.crash_count} path="/crashes" />
            <ContextStat label="Reports" value={summary.report_count} path="/reports" />
            <ContextStat label="Diffs" value={summary.diff_count} path="/diffs" />
          </div>

          {/* Workspace */}
          <div className="context-card">
            <div className="context-card-label">Workspace</div>
            <div className="context-card-value context-card-value--mono">{summary.workspace}</div>
          </div>

          {/* Version */}
          {summary.version && (
            <div className="context-card">
              <div className="context-card-label">Version</div>
              <div className="context-card-value">{summary.version}</div>
            </div>
          )}
        </>
      )}

      {/* Quick actions */}
      <div className="context-actions">
        <div className="context-card-label">Quick Links</div>
        <div className="context-actions-grid">
          <Link to="/artifacts" className="context-action-btn">Artifacts</Link>
          <Link to="/harnesses" className="context-action-btn">Harnesses</Link>
          <Link to="/fuzzing" className="context-action-btn">Fuzzing</Link>
          <Link to="/crashes" className="context-action-btn">Crashes</Link>
          <Link to="/diffs" className="context-action-btn">Diffs</Link>
          <Link to="/reports" className="context-action-btn">Reports</Link>
          <Link to="/agent" className="context-action-btn">Agent</Link>
          <Link to="/settings" className="context-action-btn">Settings</Link>
        </div>
      </div>
    </div>
  );
}

function ContextStat({ label, value, path }: { label: string; value: number; path: string }) {
  return (
    <Link to={path} className="context-stat">
      <span className="context-stat-value">{value}</span>
      <span className="context-stat-label">{label}</span>
    </Link>
  );
}
