import { useMemo } from "react";
import { Link } from "react-router-dom";

import { PageContainer } from "../app/layout/PageContainer";
import { Card } from "../components/Card";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { SafetyWarning } from "../components/SafetyWarning";
import { StatCard } from "../components/StatCard";
import { SAFETY_MESSAGE } from "../lib/constants";
import { formatDate } from "../lib/format";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";

export function Dashboard() {
  const { data, loading, error } = useApi(async () => {
    const [health, settings, artifacts, fuzz, crashes, reports, plans] = await Promise.all([
      api.getHealth(),
      api.getSettings(),
      api.listArtifacts(),
      api.listFuzzCampaigns(),
      api.listCrashes(),
      api.listReports(),
      api.listAgentPlans(),
    ]);

    const analysisResults = await Promise.all(
      artifacts.map(async (artifact) => {
        try {
          return await api.getAnalysis(artifact.id);
        } catch {
          return null;
        }
      }),
    );

    const harnessGroups = await Promise.all(
      artifacts.map(async (artifact) => {
        try {
          return await api.listHarnessesByArtifact(artifact.id);
        } catch {
          return null;
        }
      }),
    );

    const functionGroups = await Promise.all(
      artifacts.map(async (artifact) => {
        try {
          return await api.listFunctions(artifact.id);
        } catch {
          return null;
        }
      }),
    );

    return {
      health,
      settings,
      artifacts,
      analysesCount: analysisResults.filter(Boolean).length,
      harnessesCount: harnessGroups.reduce((sum, group) => sum + (group?.items.length ?? 0), 0),
      functionsCount: functionGroups.reduce((sum, group) => sum + (group?.items.length ?? 0), 0),
      activeFuzzCount: fuzz.items.filter((item) => item.status === "running").length,
      crashesCount: crashes.items.length,
      reportsCount: reports.items.length,
      plans,
    };
  }, []);

  const recentItems = useMemo(() => {
    if (!data) return [];
    return [...data.artifacts]
      .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
      .slice(0, 6);
  }, [data]);

  if (loading) return <LoadingState label="Loading dashboard" />;
  if (error) return <ErrorState message={error} />;
  if (!data) return null;

  return (
    <PageContainer>
      <PageHeader
        title="Research cockpit"
        subtitle="Live workspace overview and recommended safe next actions."
      />

      <SafetyWarning text={SAFETY_MESSAGE} />

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Version" value={data.health.version ?? "-"} detail={data.health.service} />
        <StatCard label="Workspace" value={data.settings.workspace_root} />
        <StatCard label="Artifacts" value={data.artifacts.length} />
        <StatCard label="Analyses" value={data.analysesCount} />
        <StatCard label="Functions" value={data.functionsCount} />
        <StatCard label="Harnesses" value={data.harnessesCount} />
        <StatCard label="Active fuzz" value={data.activeFuzzCount} />
        <StatCard label="Crashes" value={data.crashesCount} />
        <StatCard label="Reports" value={data.reportsCount} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Recent activity">
          <ul className="space-y-2 text-sm text-slate-200">
            {recentItems.length ? (
              recentItems.map((artifact) => (
                <li key={artifact.id} className="rounded-md border border-slate-800 bg-slate-950/40 p-2">
                  <p className="font-medium">{artifact.filename}</p>
                  <p className="text-xs text-slate-400">{formatDate(artifact.created_at)}</p>
                </li>
              ))
            ) : (
              <li className="text-slate-400">No recent artifacts</li>
            )}
          </ul>
        </Card>

        <Card title="Recommended next actions">
          <ol className="list-decimal space-y-2 pl-5 text-sm text-slate-200">
            <li>Ingest or select an artifact from the artifacts page.</li>
            <li>Run static analysis and review high-risk functions.</li>
            <li>Generate harnesses only for authorized local workflows.</li>
            <li>Review crash evidence before generating reports.</li>
          </ol>
          <div className="mt-3 flex flex-wrap gap-2 text-sm">
            <Link className="rounded-md border border-slate-700 px-3 py-1 hover:bg-slate-800" to="/artifacts">
              Open artifacts
            </Link>
            <Link className="rounded-md border border-slate-700 px-3 py-1 hover:bg-slate-800" to="/agent">
              Open agent
            </Link>
          </div>
        </Card>
      </div>

      <Card title="Agent plans">
        <p className="text-sm text-slate-300">Current plans: {data.plans.items.length}</p>
      </Card>
    </PageContainer>
  );
}
