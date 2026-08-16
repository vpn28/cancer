import { useState } from "react";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ErrorState } from "../components/ErrorState";
import { EvidenceBlock } from "../components/EvidenceBlock";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { Table } from "../components/Table";
import { api } from "../lib/api";
import type { LLMNoteRead } from "../lib/types";
import { formatDate } from "../lib/format";
import { useApi, useMutation } from "../lib/hooks";

export function Crashes() {
  const query = useApi(() => api.listCrashes(), []);
  const explainMutation = useMutation((crashId: string) => api.explainCrash(crashId));
  const [note, setNote] = useState<LLMNoteRead | null>(null);

  const onExplain = async (crashId: string) => {
    const result = await explainMutation.execute(crashId);
    setNote(result);
  };

  return (
    <PageContainer>
      <PageHeader title="Crashes" subtitle="Crash and hang evidence triage." />

      {query.loading ? <LoadingState label="Loading crashes" /> : null}
      {query.error ? <ErrorState message={query.error} /> : null}
      {explainMutation.error ? <ErrorState message={explainMutation.error} /> : null}

      <Card>
        <Table
          columns={[
            { key: "id", label: "Crash", sortable: true, sortValue: (row) => row.id, render: (row) => row.id.slice(0, 8) },
            { key: "kind", label: "Kind", sortable: true, sortValue: (row) => row.crash_kind, render: (row) => row.crash_kind },
            { key: "severity", label: "Severity", sortable: true, sortValue: (row) => row.severity_hint, render: (row) => <StatusBadge value={row.severity_hint} /> },
            { key: "created", label: "Created", sortable: true, sortValue: (row) => row.created_at, render: (row) => formatDate(row.created_at) },
            { key: "actions", label: "Actions", render: (row) => <Button className="py-1" onClick={() => onExplain(row.id)}>Explain</Button> },
          ]}
          rows={query.data?.items ?? []}
          searchBy={(row) => `${row.id} ${row.stack_hash} ${row.signal}`}
          emptyTitle="No crashes"
          emptyDescription="Import crash candidates from fuzz campaigns."
        />
      </Card>

      {note ? (
        <EvidenceBlock
          hypothesis={note.hypothesis}
          evidence={note.evidence}
          missingEvidence={note.missing_evidence}
          confidence={note.confidence}
          safeNextSteps={note.safe_next_steps}
          rawText={note.rendered_text}
        />
      ) : null}
    </PageContainer>
  );
}
