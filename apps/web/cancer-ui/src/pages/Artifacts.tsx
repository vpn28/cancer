import { Link } from "react-router-dom";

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

export function Artifacts() {
  const { version, refresh } = useRefresh();
  const { data, loading, error } = useApi(() => api.listArtifacts(), [version]);
  const ingestMutation = useMutation((path: string) => api.ingestArtifact(path));

  const onIngest = async () => {
    const path = window.prompt("Enter local artifact path");
    if (!path) return;
    await ingestMutation.execute(path);
    refresh();
  };

  return (
    <PageContainer>
      <PageHeader
        title="Artifacts"
        subtitle="Workspace artifact inventory with direct drill-down."
        action={<Button onClick={onIngest}>Ingest artifact</Button>}
      />

      {loading ? <LoadingState label="Loading artifacts" /> : null}
      {error ? <ErrorState message={error} /> : null}
      {ingestMutation.error ? <ErrorState message={ingestMutation.error} /> : null}

      <Card>
        <Table
          columns={[
            {
              key: "filename",
              label: "Filename",
              sortable: true,
              sortValue: (row) => row.filename,
              render: (row) => <Link className="text-cyan-300 hover:underline" to={`/artifacts/${row.id}`}>{row.filename}</Link>,
            },
            { key: "type", label: "Type", sortable: true, sortValue: (row) => row.detected_type, render: (row) => row.detected_type },
            { key: "size", label: "Size", sortable: true, sortValue: (row) => row.size_bytes, render: (row) => row.size_bytes.toLocaleString() },
            { key: "created", label: "Created", sortable: true, sortValue: (row) => row.created_at, render: (row) => formatDate(row.created_at) },
          ]}
          rows={data ?? []}
          searchBy={(row) => `${row.filename} ${row.detected_type} ${row.sha256}`}
          searchPlaceholder="Search artifacts"
          emptyTitle="No artifacts"
          emptyDescription="Ingest a local sample to start analysis."
        />
      </Card>
    </PageContainer>
  );
}
