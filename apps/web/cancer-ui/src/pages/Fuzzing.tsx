import { useMemo, useState } from "react";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { SafetyWarning } from "../components/SafetyWarning";
import { StatusBadge } from "../components/StatusBadge";
import { Table } from "../components/Table";
import { SAFETY_MESSAGE } from "../lib/constants";
import { api } from "../lib/api";
import { formatDate } from "../lib/format";
import { useApi, useMutation, useRefresh } from "../lib/hooks";

export function Fuzzing() {
  const { version, refresh } = useRefresh();
  const campaignsQuery = useApi(() => api.listFuzzCampaigns(), [version]);
  const artifactsQuery = useApi(() => api.listArtifacts(), [version]);
  const [selectedArtifact, setSelectedArtifact] = useState("");
  const harnessesQuery = useApi(
    () => (selectedArtifact ? api.listHarnessesByArtifact(selectedArtifact) : Promise.resolve({ artifact_id: "", items: [], warnings: [] })),
    [selectedArtifact, version],
  );
  const [selectedHarness, setSelectedHarness] = useState("");

  const createMutation = useMutation(() => api.createFuzzCampaign(selectedArtifact, selectedHarness));
  const runMutation = useMutation((id: string) => api.runFuzzCampaign(id));
  const stopMutation = useMutation((id: string) => api.stopFuzzCampaign(id));

  const canCreate = useMemo(() => Boolean(selectedArtifact && selectedHarness), [selectedArtifact, selectedHarness]);

  const onCreate = async () => {
    if (!canCreate) return;
    await createMutation.execute(undefined);
    refresh();
  };

  return (
    <PageContainer>
      <PageHeader title="Fuzzing" subtitle="Campaign management for local authorized fuzz workflows." />
      <SafetyWarning text={SAFETY_MESSAGE} />

      <Card title="Create campaign">
        <div className="grid gap-3 md:grid-cols-3">
          <select className="rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm" value={selectedArtifact} onChange={(e) => setSelectedArtifact(e.target.value)}>
            <option value="">Select artifact</option>
            {(artifactsQuery.data ?? []).map((item) => <option key={item.id} value={item.id}>{item.filename}</option>)}
          </select>
          <select className="rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm" value={selectedHarness} onChange={(e) => setSelectedHarness(e.target.value)}>
            <option value="">Select harness</option>
            {(harnessesQuery.data?.items ?? []).map((item) => <option key={item.id} value={item.id}>{item.id.slice(0, 8)} · {item.harness_type}</option>)}
          </select>
          <Button onClick={onCreate} disabled={!canCreate || createMutation.loading}>Create campaign</Button>
        </div>
      </Card>

      {campaignsQuery.loading ? <LoadingState label="Loading campaigns" /> : null}
      {campaignsQuery.error ? <ErrorState message={campaignsQuery.error} /> : null}
      {createMutation.error ? <ErrorState message={createMutation.error} /> : null}
      {runMutation.error ? <ErrorState message={runMutation.error} /> : null}
      {stopMutation.error ? <ErrorState message={stopMutation.error} /> : null}

      <Card>
        <Table
          columns={[
            { key: "id", label: "ID", sortable: true, sortValue: (row) => row.id, render: (row) => row.id.slice(0, 8) },
            { key: "status", label: "Status", sortable: true, sortValue: (row) => row.status, render: (row) => <StatusBadge value={row.status} /> },
            { key: "engine", label: "Engine", sortable: true, sortValue: (row) => row.engine, render: (row) => row.engine },
            { key: "crashes", label: "Crashes", sortable: true, sortValue: (row) => row.crashes, render: (row) => row.crashes },
            { key: "updated", label: "Updated", sortable: true, sortValue: (row) => row.updated_at, render: (row) => formatDate(row.updated_at) },
            {
              key: "actions",
              label: "Actions",
              render: (row) => (
                <div className="flex gap-2">
                  <Button className="py-1" onClick={() => runMutation.execute(row.id).then(refresh)}>Run</Button>
                  <Button className="py-1" variant="danger" onClick={() => stopMutation.execute(row.id).then(refresh)}>Stop</Button>
                </div>
              ),
            },
          ]}
          rows={campaignsQuery.data?.items ?? []}
          searchBy={(row) => `${row.id} ${row.status} ${row.engine}`}
          emptyTitle="No campaigns"
          emptyDescription="Create a campaign from artifact + harness selection."
        />
      </Card>
    </PageContainer>
  );
}
