import { useState } from "react";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { CodeBlock } from "../components/CodeBlock";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { Table } from "../components/Table";
import { api } from "../lib/api";
import { toPrettyJson } from "../lib/format";
import { useApi, useMutation, useRefresh } from "../lib/hooks";

export function Agent() {
  const { version, refresh } = useRefresh();
  const plansQuery = useApi(() => api.listAgentPlans(), [version]);
  const artifactsQuery = useApi(() => api.listArtifacts(), [version]);
  const [artifactId, setArtifactId] = useState("");
  const [selectedPlanId, setSelectedPlanId] = useState("");
  const planQuery = useApi(
    () => (selectedPlanId ? api.getAgentPlan(selectedPlanId) : Promise.resolve(null)),
    [selectedPlanId, version],
  );

  const createMutation = useMutation(() => api.createAgentPlan(artifactId));
  const runMutation = useMutation((planId: string) => api.runAgentPlan(planId));
  const approveMutation = useMutation((stepId: string) => api.approveAgentStep(stepId));
  const rejectMutation = useMutation((stepId: string) => api.rejectAgentStep(stepId));

  const onCreate = async () => {
    if (!artifactId) return;
    const plan = await createMutation.execute(undefined);
    setSelectedPlanId(plan.id);
    refresh();
  };

  return (
    <PageContainer>
      <PageHeader title="Agent" subtitle="Transparent agent plans with explicit approval gates." />

      <Card title="Create plan">
        <div className="flex flex-wrap gap-3">
          <select className="min-w-[260px] rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm" value={artifactId} onChange={(event) => setArtifactId(event.target.value)}>
            <option value="">Select artifact</option>
            {(artifactsQuery.data ?? []).map((artifact) => (
              <option key={artifact.id} value={artifact.id}>{artifact.filename}</option>
            ))}
          </select>
          <Button onClick={onCreate} disabled={!artifactId || createMutation.loading}>Create plan</Button>
        </div>
      </Card>

      {plansQuery.loading ? <LoadingState label="Loading plans" /> : null}
      {plansQuery.error ? <ErrorState message={plansQuery.error} /> : null}
      {createMutation.error ? <ErrorState message={createMutation.error} /> : null}
      {runMutation.error ? <ErrorState message={runMutation.error} /> : null}
      {approveMutation.error ? <ErrorState message={approveMutation.error} /> : null}
      {rejectMutation.error ? <ErrorState message={rejectMutation.error} /> : null}

      <Card>
        <Table
          columns={[
            { key: "id", label: "Plan", sortable: true, sortValue: (row) => row.id, render: (row) => <button type="button" className="text-cyan-300 hover:underline" onClick={() => setSelectedPlanId(row.id)}>{row.id.slice(0, 8)}</button> },
            { key: "status", label: "Status", sortable: true, sortValue: (row) => row.status, render: (row) => <StatusBadge value={row.status} /> },
            { key: "objective", label: "Objective", sortable: true, sortValue: (row) => row.objective, render: (row) => row.objective },
            { key: "steps", label: "Steps", sortable: true, sortValue: (row) => row.step_count, render: (row) => row.step_count },
            { key: "actions", label: "Actions", render: (row) => <Button className="py-1" onClick={() => runMutation.execute(row.id).then(refresh)}>Run</Button> },
          ]}
          rows={plansQuery.data?.items ?? []}
          searchBy={(row) => `${row.id} ${row.status} ${row.objective}`}
          emptyTitle="No plans"
          emptyDescription="Create a plan to begin staged analysis actions."
        />
      </Card>

      {planQuery.data ? (
        <Card title="Plan steps">
          <div className="space-y-3">
            {planQuery.data.steps.map((step: { id: string; order: number; description: string; status: string; approval_state: string; input: unknown }) => (
              <div key={step.id} className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
                <p className="text-sm font-semibold">Step {step.order}: {step.description}</p>
                <p className="mt-1 text-xs text-slate-400">Status: {step.status} · Approval: {step.approval_state}</p>
                <div className="mt-2 flex flex-wrap gap-2">
                  <Button className="py-1" onClick={() => approveMutation.execute(step.id).then(refresh)}>Approve</Button>
                  <Button className="py-1" variant="danger" onClick={() => rejectMutation.execute(step.id).then(refresh)}>Reject</Button>
                </div>
                <div className="mt-2"><CodeBlock code={toPrettyJson(step.input)} /></div>
              </div>
            ))}
          </div>
        </Card>
      ) : null}
    </PageContainer>
  );
}
