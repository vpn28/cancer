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
import { formatDate } from "../lib/format";
import { useApi, useMutation, useRefresh } from "../lib/hooks";
import type { LLMNoteRead, PatchDiffRead } from "../lib/types";

export function Diffs() {
  const { version, refresh } = useRefresh();
  const query = useApi(() => api.listDiffs(), [version]);
  const runMutation = useMutation((diffId: string) => api.runDiff(diffId));
  const explainMutation = useMutation((diffId: string) => api.explainDiff(diffId));
  const reportMutation = useMutation((diffId: string) => api.generateReportFromDiff(diffId));

  const [oldArtifactId, setOldArtifactId] = useState("");
  const [newArtifactId, setNewArtifactId] = useState("");
  const createMutation = useMutation(() => api.createDiff(oldArtifactId, newArtifactId));

  const [selectedDiff, setSelectedDiff] = useState<PatchDiffRead | null>(null);
  const [note, setNote] = useState<LLMNoteRead | null>(null);
  const [functions, setFunctions] = useState<Record<string, unknown>[] | null>(null);

  const onCreate = async () => {
    const diff = await createMutation.execute(undefined as never);
    setOldArtifactId("");
    setNewArtifactId("");
    refresh();
    setSelectedDiff(diff);
  };

  const onRun = async (diffId: string) => {
    const diff = await runMutation.execute(diffId);
    refresh();
    setSelectedDiff(diff);
  };

  const onExplain = async (diffId: string) => {
    const result = await explainMutation.execute(diffId);
    setNote(result);
  };

  const onShowFunctions = async (diffId: string) => {
    const result = await api.getDiffFunctions(diffId);
    setFunctions(result);
  };

  const onReport = async (diffId: string) => {
    await reportMutation.execute(diffId);
  };

  return (
    <PageContainer>
      <PageHeader
        title="Patch Diffs"
        subtitle="Compare two artifact versions to identify changed functions and root-cause candidates. Evidence only — requires manual validation."
      />

      {query.loading ? <LoadingState label="Loading diffs" /> : null}
      {query.error ? <ErrorState message={query.error} /> : null}
      {runMutation.error ? <ErrorState message={runMutation.error} /> : null}
      {explainMutation.error ? <ErrorState message={explainMutation.error} /> : null}
      {createMutation.error ? <ErrorState message={createMutation.error} /> : null}
      {reportMutation.error ? <ErrorState message={reportMutation.error} /> : null}

      {/* Create form */}
      <Card>
        <h2 className="text-base font-semibold mb-3">Create new diff</h2>
        <div className="flex gap-3 flex-wrap">
          <input
            className="border border-neutral-700 bg-neutral-900 rounded px-3 py-2 text-sm flex-1 min-w-48"
            placeholder="Old artifact ID (vulnerable)"
            value={oldArtifactId}
            onChange={(e) => setOldArtifactId(e.target.value)}
          />
          <input
            className="border border-neutral-700 bg-neutral-900 rounded px-3 py-2 text-sm flex-1 min-w-48"
            placeholder="New artifact ID (patched)"
            value={newArtifactId}
            onChange={(e) => setNewArtifactId(e.target.value)}
          />
          <Button onClick={onCreate} disabled={!oldArtifactId || !newArtifactId}>
            Create diff
          </Button>
        </div>
      </Card>

      {/* List */}
      <Card>
        <Table
          columns={[
            {
              key: "id",
              label: "ID",
              sortable: true,
              sortValue: (row) => row.id,
              render: (row) => (
                <button
                  className="font-mono text-blue-400 hover:underline text-sm"
                  onClick={() => setSelectedDiff(row)}
                >
                  {row.id.slice(0, 8)}
                </button>
              ),
            },
            {
              key: "status",
              label: "Status",
              sortable: true,
              sortValue: (row) => row.status,
              render: (row) => <StatusBadge value={row.status} />,
            },
            { key: "changed", label: "Changed", sortable: true, sortValue: (row) => row.changed_function_count, render: (row) => row.changed_function_count },
            { key: "added", label: "Added", sortable: true, sortValue: (row) => row.added_function_count, render: (row) => row.added_function_count },
            { key: "removed", label: "Removed", sortable: true, sortValue: (row) => row.removed_function_count, render: (row) => row.removed_function_count },
            {
              key: "risk",
              label: "Risk Δ",
              sortable: true,
              sortValue: (row) => row.risk_delta,
              render: (row) => (
                <span className={row.risk_delta > 0 ? "text-red-400" : row.risk_delta < 0 ? "text-green-400" : "text-neutral-400"}>
                  {row.risk_delta > 0 ? "+" : ""}{row.risk_delta}
                </span>
              ),
            },
            { key: "created", label: "Created", sortable: true, sortValue: (row) => row.created_at, render: (row) => formatDate(row.created_at) },
            {
              key: "actions",
              label: "Actions",
              render: (row) => (
                <div className="flex gap-2">
                  {row.status === "created" && (
                    <Button className="py-1 text-xs" onClick={() => onRun(row.id)} disabled={runMutation.loading}>
                      Run
                    </Button>
                  )}
                  {row.status === "completed" && (
                    <>
                      <Button className="py-1 text-xs" onClick={() => onExplain(row.id)} disabled={explainMutation.loading}>
                        Explain
                      </Button>
                      <Button className="py-1 text-xs" onClick={() => onShowFunctions(row.id)}>
                        Functions
                      </Button>
                      <Button className="py-1 text-xs" onClick={() => onReport(row.id)} disabled={reportMutation.loading}>
                        Report
                      </Button>
                    </>
                  )}
                </div>
              ),
            },
          ]}
          rows={query.data?.items ?? []}
          searchBy={(row) => `${row.id} ${row.old_artifact_id} ${row.new_artifact_id} ${row.status}`}
          emptyTitle="No patch diffs"
          emptyDescription="Create a diff by providing two artifact IDs above."
        />
      </Card>

      {/* Detail panel */}
      {selectedDiff && (
        <Card>
          <h2 className="text-base font-semibold mb-3">Diff detail: {selectedDiff.id.slice(0, 8)}</h2>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
            <dt className="text-neutral-400">Old artifact</dt>
            <dd className="font-mono">{selectedDiff.old_artifact_id.slice(0, 8)}</dd>
            <dt className="text-neutral-400">New artifact</dt>
            <dd className="font-mono">{selectedDiff.new_artifact_id.slice(0, 8)}</dd>
            <dt className="text-neutral-400">Status</dt>
            <dd><StatusBadge value={selectedDiff.status} /></dd>
            <dt className="text-neutral-400">Changed / Added / Removed</dt>
            <dd>{selectedDiff.changed_function_count} / {selectedDiff.added_function_count} / {selectedDiff.removed_function_count}</dd>
            <dt className="text-neutral-400">Risk delta</dt>
            <dd className={selectedDiff.risk_delta > 0 ? "text-red-400" : selectedDiff.risk_delta < 0 ? "text-green-400" : ""}>
              {selectedDiff.risk_delta > 0 ? "+" : ""}{selectedDiff.risk_delta}
            </dd>
          </dl>
          {selectedDiff.root_cause_candidates.length > 0 && (
            <div className="mt-4">
              <p className="text-xs text-amber-400 mb-2">
                Root-cause candidates (hypothesis only — requires manual validation):
              </p>
              <ul className="text-sm space-y-1">
                {selectedDiff.root_cause_candidates.slice(0, 5).map((c, i) => (
                  <li key={i} className="font-mono">
                    {String((c as Record<string, unknown>).name ?? "unknown")}
                    {" "}rcc={Number((c as Record<string, unknown>).rcc_score ?? 0).toFixed(2)}
                    {" "}sim={Number((c as Record<string, unknown>).similarity ?? 1).toFixed(2)}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {selectedDiff.changed_strings.length > 0 && (
            <div className="mt-4">
              <p className="text-xs text-neutral-400 mb-1">Changed strings (sample):</p>
              <ul className="text-xs font-mono space-y-0.5">
                {selectedDiff.changed_strings.slice(0, 10).map((s, i) => <li key={i}>{s}</li>)}
              </ul>
            </div>
          )}
          <button className="mt-3 text-xs text-neutral-500 hover:text-neutral-300" onClick={() => setSelectedDiff(null)}>
            Close
          </button>
        </Card>
      )}

      {/* Changed functions */}
      {functions && (
        <Card>
          <h2 className="text-base font-semibold mb-3">Changed functions</h2>
          <p className="text-xs text-amber-400 mb-3">Evidence only — similarity scores and risk deltas are heuristic estimates.</p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-neutral-400 border-b border-neutral-700">
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Old name</th>
                  <th className="py-2 pr-4">New name</th>
                  <th className="py-2 pr-4">Similarity</th>
                  <th className="py-2 pr-4">Risk Δ</th>
                  <th className="py-2">RCC Score</th>
                </tr>
              </thead>
              <tbody>
                {functions.map((fn, i) => {
                  const f = fn as Record<string, unknown>;
                  const riskDelta = (Number(f.new_risk_score ?? 0) - Number(f.old_risk_score ?? 0));
                  return (
                    <tr key={i} className="border-b border-neutral-800 hover:bg-neutral-800/40">
                      <td className="py-2 pr-4">
                        <StatusBadge value={String(f.change_type ?? "changed")} />
                      </td>
                      <td className="py-2 pr-4 font-mono text-xs">{String(f.old_name ?? "—")}</td>
                      <td className="py-2 pr-4 font-mono text-xs">{String(f.new_name ?? "—")}</td>
                      <td className="py-2 pr-4">{Number(f.similarity_score ?? 0).toFixed(2)}</td>
                      <td className={`py-2 pr-4 ${riskDelta > 0 ? "text-red-400" : riskDelta < 0 ? "text-green-400" : ""}`}>
                        {riskDelta > 0 ? "+" : ""}{riskDelta}
                      </td>
                      <td className="py-2">{Number(f.root_cause_candidate_score ?? 0).toFixed(2)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <button className="mt-3 text-xs text-neutral-500 hover:text-neutral-300" onClick={() => setFunctions(null)}>
            Close
          </button>
        </Card>
      )}

      {/* LLM explanation */}
      {note && (
        <EvidenceBlock
          hypothesis={note.hypothesis}
          evidence={note.evidence}
          missingEvidence={note.missing_evidence}
          confidence={note.confidence}
          safeNextSteps={note.safe_next_steps}
          rawText={note.rendered_text}
        />
      )}
    </PageContainer>
  );
}
