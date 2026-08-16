import { PageContainer } from "../app/layout/PageContainer";
import { Card } from "../components/Card";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { api } from "../lib/api";
import { maskSensitive } from "../lib/format";
import { useApi } from "../lib/hooks";

export function Settings() {
  const query = useApi(() => api.getSettings(), []);

  return (
    <PageContainer>
      <PageHeader title="Settings" subtitle="Runtime configuration and local tool availability." />

      {query.loading ? <LoadingState label="Loading settings" /> : null}
      {query.error ? <ErrorState message={query.error} /> : null}

      {query.data ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Application">
            <dl className="space-y-2 text-sm text-slate-200">
              <div><dt className="text-slate-400">App</dt><dd>{query.data.app_name}</dd></div>
              <div><dt className="text-slate-400">Version</dt><dd>{query.data.version}</dd></div>
              <div><dt className="text-slate-400">Workspace</dt><dd className="break-all">{query.data.workspace_root}</dd></div>
              <div><dt className="text-slate-400">DB URL</dt><dd className="break-all">{maskSensitive(query.data.database_url)}</dd></div>
              <div><dt className="text-slate-400">LLM Provider</dt><dd>{query.data.llm_provider || "disabled"}</dd></div>
              <div><dt className="text-slate-400">LLM Model</dt><dd>{query.data.llm_model || "-"}</dd></div>
              <div><dt className="text-slate-400">LLM Base URL</dt><dd>{maskSensitive(query.data.llm_base_url || "")}</dd></div>
            </dl>
          </Card>

          <Card title="Ghidra">
            {!query.data.ghidra_enabled && (
              <div className="mb-3 rounded-md border border-yellow-700 bg-yellow-900/30 px-3 py-2 text-sm text-yellow-300">
                Ghidra is disabled. Set <code className="text-yellow-200">CANCER_GHIDRA_ENABLED=true</code> and
                configure <code className="text-yellow-200">CANCER_GHIDRA_HOME</code> to enable decompilation analysis.
              </div>
            )}
            <dl className="space-y-2 text-sm text-slate-200">
              <div className="flex items-center justify-between">
                <dt className="text-slate-400">Enabled</dt>
                <dd><StatusBadge value={query.data.ghidra_enabled ? "enabled" : "disabled"} /></dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-slate-400">Configured</dt>
                <dd><StatusBadge value={query.data.ghidra_configured ? "configured" : "not configured"} /></dd>
              </div>
              <div><dt className="text-slate-400">Ghidra Home</dt><dd className="break-all">{query.data.ghidra_home || "-"}</dd></div>
            </dl>
          </Card>

          <Card title="Tool availability">
            <ul className="space-y-2 text-sm">
              {Object.entries(query.data.available_tools).map(([tool, available]) => (
                <li key={tool} className="flex items-center justify-between rounded-md border border-slate-800 px-3 py-2">
                  <span>{tool}</span>
                  <StatusBadge value={available ? "available" : "missing"} />
                </li>
              ))}
            </ul>
          </Card>
        </div>
      ) : null}
    </PageContainer>
  );
}
