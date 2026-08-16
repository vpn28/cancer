import { Link, useParams } from "react-router-dom";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { api } from "../lib/api";
import { useApi, useMutation, useRefresh } from "../lib/hooks";

export function ArtifactDetail() {
  const { artifactId = "" } = useParams();
  const { version, refresh } = useRefresh();

  const artifactQuery = useApi(() => api.getArtifact(artifactId), [artifactId, version]);
  const analysisQuery = useApi(() => api.getAnalysis(artifactId), [artifactId, version]);
  const ghidraQuery = useApi(() => api.getGhidraStatus(), []);
  const ghidraMutation = useMutation(() => api.runGhidraAnalysis(artifactId));

  const runGhidra = async () => {
    await ghidraMutation.execute(undefined);
    refresh();
  };

  if (artifactQuery.loading) return <LoadingState label="Loading artifact" />;
  if (artifactQuery.error) return <ErrorState message={artifactQuery.error} />;
  if (!artifactQuery.data) return null;

  const artifact = artifactQuery.data;

  return (
    <PageContainer>
      <PageHeader title={artifact.filename} subtitle="Artifact metadata and quick actions." />

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Metadata">
          <dl className="space-y-2 text-sm text-slate-200">
            <div><dt className="text-slate-400">Type</dt><dd>{artifact.detected_type}</dd></div>
            <div><dt className="text-slate-400">Size</dt><dd>{artifact.size_bytes.toLocaleString()} bytes</dd></div>
            <div><dt className="text-slate-400">SHA256</dt><dd className="break-all text-xs">{artifact.sha256}</dd></div>
            <div><dt className="text-slate-400">Workspace path</dt><dd className="break-all text-xs">{artifact.workspace_path}</dd></div>
          </dl>
        </Card>

        <Card title="Quick actions">
          <div className="flex flex-wrap gap-2">
            <Link className="rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" to={`/analysis/${artifact.id}`}>Analysis</Link>
            <Link className="rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" to={`/functions/${artifact.id}`}>Functions</Link>
          </div>
        </Card>
      </div>

      <Card title="Latest analysis">
        {analysisQuery.loading ? <LoadingState label="Loading analysis" /> : null}
        {analysisQuery.error ? <p className="text-sm text-slate-400">No analysis yet</p> : null}
        {analysisQuery.data ? (
          <div className="space-y-2 text-sm">
            <p>
              Status: <StatusBadge value={analysisQuery.data.status} />
            </p>
            <p>Format: {analysisQuery.data.file_format}</p>
            <p>Architecture: {analysisQuery.data.architecture}</p>
            <p>Warnings: {analysisQuery.data.warnings.length}</p>
          </div>
        ) : null}
      </Card>

      <Card title="Ghidra">
        {ghidraQuery.loading ? <LoadingState label="Checking Ghidra" /> : null}
        {ghidraQuery.data ? (
          <div className="space-y-3">
            {!ghidraQuery.data.available && (
              <div className="rounded-md border border-yellow-700 bg-yellow-900/30 px-3 py-2 text-sm text-yellow-300">
                Ghidra is not configured. Set <code className="text-yellow-200">CANCER_GHIDRA_ENABLED=true</code> and{" "}
                <code className="text-yellow-200">CANCER_GHIDRA_HOME</code> to enable decompilation analysis.
              </div>
            )}
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <div className="flex items-center justify-between">
                <dt className="text-slate-400">Enabled</dt>
                <dd><StatusBadge value={ghidraQuery.data.enabled ? "enabled" : "disabled"} /></dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-slate-400">Configured</dt>
                <dd><StatusBadge value={ghidraQuery.data.configured ? "configured" : "not configured"} /></dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-slate-400">Available</dt>
                <dd><StatusBadge value={ghidraQuery.data.available ? "available" : "unavailable"} /></dd>
              </div>
            </dl>
            {ghidraQuery.data.warnings.length > 0 && (
              <ul className="space-y-1 text-xs text-yellow-400">
                {ghidraQuery.data.warnings.map((w, i) => <li key={i}>{w}</li>)}
              </ul>
            )}
            {ghidraQuery.data.available && (
              <div className="pt-1">
                <Button onClick={runGhidra} disabled={ghidraMutation.loading}>
                  {ghidraMutation.loading ? "Running…" : "Run Ghidra analysis"}
                </Button>
                {ghidraMutation.error ? <p className="mt-2 text-sm text-red-300">{ghidraMutation.error}</p> : null}
              </div>
            )}
          </div>
        ) : null}
      </Card>
    </PageContainer>
  );
}
