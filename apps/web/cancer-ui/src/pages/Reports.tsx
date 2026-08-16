import { useState } from "react";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { MarkdownPreview } from "../components/MarkdownPreview";
import { PageHeader } from "../components/PageHeader";
import { SafetyWarning } from "../components/SafetyWarning";
import { Table } from "../components/Table";
import { SAFETY_MESSAGE } from "../lib/constants";
import { api } from "../lib/api";
import type { ReportRead } from "../lib/types";
import { formatDate } from "../lib/format";
import { useApi, useMutation, useRefresh } from "../lib/hooks";

export function Reports() {
  const { version, refresh } = useRefresh();
  const reportsQuery = useApi(() => api.listReports(), [version]);
  const artifactsQuery = useApi(() => api.listArtifacts(), [version]);
  const [selectedArtifact, setSelectedArtifact] = useState("");
  const [selectedReport, setSelectedReport] = useState<ReportRead | null>(null);

  const generateMutation = useMutation(() => api.generateReport({ artifact_id: selectedArtifact, format: "markdown" }));

  const onGenerate = async () => {
    if (!selectedArtifact) return;
    const report = await generateMutation.execute(undefined);
    setSelectedReport(report);
    refresh();
  };

  return (
    <PageContainer>
      <PageHeader title="Reports" subtitle="Evidence-backed markdown report generation." action={<Button onClick={onGenerate} disabled={!selectedArtifact || generateMutation.loading}>Generate report</Button>} />
      <SafetyWarning text={SAFETY_MESSAGE} />

      <Card title="Report target">
        <select
          className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm"
          value={selectedArtifact}
          onChange={(event) => setSelectedArtifact(event.target.value)}
        >
          <option value="">Select artifact</option>
          {(artifactsQuery.data ?? []).map((artifact) => (
            <option key={artifact.id} value={artifact.id}>{artifact.filename}</option>
          ))}
        </select>
      </Card>

      {reportsQuery.loading ? <LoadingState label="Loading reports" /> : null}
      {reportsQuery.error ? <ErrorState message={reportsQuery.error} /> : null}
      {generateMutation.error ? <ErrorState message={generateMutation.error} /> : null}

      <Card>
        <Table
          columns={[
            { key: "id", label: "Report", sortable: true, sortValue: (row) => row.id, render: (row) => <button type="button" className="text-cyan-300 hover:underline" onClick={() => setSelectedReport(row)}>{row.id.slice(0, 8)}</button> },
            { key: "title", label: "Title", sortable: true, sortValue: (row) => row.title, render: (row) => row.title },
            { key: "format", label: "Format", sortable: true, sortValue: (row) => row.format, render: (row) => row.format },
            { key: "updated", label: "Updated", sortable: true, sortValue: (row) => row.updated_at, render: (row) => formatDate(row.updated_at) },
          ]}
          rows={reportsQuery.data?.items ?? []}
          searchBy={(row) => `${row.id} ${row.title}`}
          emptyTitle="No reports"
          emptyDescription="Generate a report from a selected artifact."
        />
      </Card>

      {selectedReport ? (
        <Card title="Report preview">
          <MarkdownPreview content={selectedReport.markdown_text ?? selectedReport.html_text ?? "No report body available"} />
        </Card>
      ) : null}
    </PageContainer>
  );
}
