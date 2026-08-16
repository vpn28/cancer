import { useState } from "react";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { Table } from "../components/Table";
import { api } from "../lib/api";
import { formatDate } from "../lib/format";
import { useApi, useMutation, useRefresh } from "../lib/hooks";

export function Harnesses() {
  const { version, refresh } = useRefresh();
  const artifactsQuery = useApi(() => api.listArtifacts(), [version]);
  const [artifactId, setArtifactId] = useState("");

  const harnessQuery = useApi(
    () => (artifactId ? api.listHarnessesByArtifact(artifactId) : Promise.resolve({ artifact_id: "", items: [], warnings: [] })),
    [artifactId, version],
  );

  const generateMutation = useMutation(() => api.generateHarness(artifactId, "file"));

  const onGenerate = async () => {
    if (!artifactId) return;
    await generateMutation.execute(undefined);
    refresh();
  };

  return (
    <PageContainer>
      <PageHeader
        title="Harnesses"
        subtitle="Generate and review local harness templates."
        action={<Button onClick={onGenerate} disabled={!artifactId || generateMutation.loading}>Generate file harness</Button>}
      />

      {artifactsQuery.loading ? <LoadingState label="Loading artifacts" /> : null}
      {artifactsQuery.error ? <ErrorState message={artifactsQuery.error} /> : null}

      <Card title="Artifact selection">
        <select
          className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm"
          value={artifactId}
          onChange={(event) => setArtifactId(event.target.value)}
        >
          <option value="">Select artifact</option>
          {(artifactsQuery.data ?? []).map((artifact) => (
            <option key={artifact.id} value={artifact.id}>{artifact.filename}</option>
          ))}
        </select>
      </Card>

      {generateMutation.error ? <ErrorState message={generateMutation.error} /> : null}
      {harnessQuery.loading ? <LoadingState label="Loading harnesses" /> : null}
      {harnessQuery.error ? <ErrorState message={harnessQuery.error} /> : null}

      <Card>
        <Table
          columns={[
            { key: "id", label: "ID", sortable: true, sortValue: (row) => row.id, render: (row) => row.id.slice(0, 8) },
            { key: "type", label: "Type", sortable: true, sortValue: (row) => row.harness_type, render: (row) => row.harness_type },
            { key: "status", label: "Status", sortable: true, sortValue: (row) => row.status, render: (row) => row.status },
            { key: "created", label: "Created", sortable: true, sortValue: (row) => row.created_at, render: (row) => formatDate(row.created_at) },
          ]}
          rows={harnessQuery.data?.items ?? []}
          searchBy={(row) => `${row.id} ${row.harness_type} ${row.status}`}
          emptyTitle="No harnesses"
          emptyDescription="Select an artifact and generate a harness."
        />
      </Card>
    </PageContainer>
  );
}
