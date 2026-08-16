import { useMemo, useState } from "react";
import { useParams } from "react-router-dom";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { EvidenceBlock } from "../components/EvidenceBlock";
import CallGraphView from "../components/graph/CallGraphView";
import FunctionNeighborhoodView from "../components/graph/FunctionNeighborhoodView";
import XrefsView from "../components/graph/XrefsView";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { RiskBadge } from "../components/RiskBadge";
import { StatusBadge } from "../components/StatusBadge";
import { Table } from "../components/Table";
import { api } from "../lib/api";
import type { FunctionRead, LLMNoteRead } from "../lib/types";
import { useApi, useMutation } from "../lib/hooks";

type TabId = "list" | "callgraph" | "xrefs";

const TAB_LABELS: Record<TabId, string> = {
  list: "Functions",
  callgraph: "Call Graph",
  xrefs: "Xrefs",
};

export function Functions() {
  const { artifactId = "" } = useParams();
  const query = useApi(() => api.listFunctions(artifactId), [artifactId]);
  const explainMutation = useMutation((functionId: string) => api.explainFunction(functionId));
  const [selected, setSelected] = useState<FunctionRead | null>(null);
  const [note, setNote] = useState<LLMNoteRead | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("list");

  const allFunctionsMap = useMemo(() => {
    const m = new Map<string, FunctionRead>();
    for (const fn of query.data?.items ?? []) m.set(fn.id, fn);
    return m;
  }, [query.data?.items]);

  const onExplain = async (functionId: string) => {
    const result = await explainMutation.execute(functionId);
    setNote(result);
  };

  const handleSelectFunction = (fn: FunctionRead | null) => {
    if (!fn) return;
    // If coming from callgraph with a minimal stub, try to resolve the full record
    const full = allFunctionsMap.get(fn.id) ?? fn;
    setSelected(full);
  };

  return (
    <PageContainer>
      <PageHeader title="Functions" subtitle="Risk-prioritized function review with evidence-first explanations." />

      {/* Tab bar */}
      <div className="flex gap-0 border-b border-slate-800 mb-4">
        {(["list", "callgraph", "xrefs"] as TabId[]).map((tab) => (
          <button
            key={tab}
            type="button"
            onClick={() => setActiveTab(tab)}
            className={`px-5 py-2.5 text-sm font-medium border-b-2 transition-colors ${
              activeTab === tab
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            {TAB_LABELS[tab]}
          </button>
        ))}
      </div>

      {query.loading ? <LoadingState label="Loading functions" /> : null}
      {query.error ? <ErrorState message={query.error} /> : null}

      {query.data ? (
        <>
          {/* ── LIST TAB ─────────────────────────────────────────────── */}
          {activeTab === "list" && (
            <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
              <Card>
                <Table
                  columns={[
                    {
                      key: "name",
                      label: "Function",
                      sortable: true,
                      sortValue: (row) => row.name,
                      render: (row) => (
                        <button type="button" className="text-cyan-300 hover:underline" onClick={() => setSelected(row)}>
                          {row.name}
                        </button>
                      ),
                    },
                    {
                      key: "risk",
                      label: "Risk",
                      sortable: true,
                      sortValue: (row) => row.risk_score,
                      render: (row) => <RiskBadge score={row.risk_score} />,
                    },
                    {
                      key: "source",
                      label: "Source",
                      sortable: true,
                      sortValue: (row) => row.source,
                      render: (row) => {
                        const colors: Record<string, string> = {
                          basic: "text-slate-400 bg-slate-800",
                          rabin2: "text-blue-300 bg-blue-900/50",
                          ghidra: "text-purple-300 bg-purple-900/50",
                        };
                        const cls = colors[row.source] ?? "text-slate-400 bg-slate-800";
                        return <span className={`rounded px-1.5 py-0.5 text-xs font-medium ${cls}`}>{row.source}</span>;
                      },
                    },
                    {
                      key: "status",
                      label: "Ghidra",
                      sortable: true,
                      sortValue: (row) => row.ghidra_status,
                      render: (row) => <StatusBadge value={row.ghidra_status} />,
                    },
                    {
                      key: "actions",
                      label: "Actions",
                      render: (row) => (
                        <Button className="py-1" onClick={() => onExplain(row.id)}>
                          Explain
                        </Button>
                      ),
                    },
                  ]}
                  rows={query.data.items}
                  searchBy={(row) => `${row.name} ${row.address} ${row.calls.join(" ")}`}
                  searchPlaceholder="Search functions"
                  emptyTitle="No functions"
                  emptyDescription="Run analysis first to populate function candidates."
                />
              </Card>

              <div className="space-y-4">
                <Card title="Function detail">
                  {!selected ? (
                    <EmptyState title="Select a function" description="Choose a function row to view call graph and decompiled preview." />
                  ) : (
                    <div className="space-y-3 text-sm text-slate-200">
                      <dl className="space-y-1.5">
                        <div className="flex gap-2"><dt className="text-slate-400 w-20 shrink-0">Name</dt><dd className="break-all">{selected.name}</dd></div>
                        <div className="flex gap-2"><dt className="text-slate-400 w-20 shrink-0">Address</dt><dd className="font-mono text-xs">{selected.address}</dd></div>
                        <div className="flex gap-2"><dt className="text-slate-400 w-20 shrink-0">Source</dt><dd>{selected.source}</dd></div>
                        <div className="flex gap-2"><dt className="text-slate-400 w-20 shrink-0">Ghidra</dt><dd><StatusBadge value={selected.ghidra_status} /></dd></div>
                      </dl>

                      {selected.callers.length > 0 && (
                        <div>
                          <p className="text-slate-400 mb-1">Callers ({selected.callers.length})</p>
                          <ul className="space-y-0.5 max-h-28 overflow-y-auto">
                            {selected.callers.map((c) => <li key={c} className="font-mono text-xs text-cyan-300">{c}</li>)}
                          </ul>
                        </div>
                      )}

                      {selected.callees.length > 0 && (
                        <div>
                          <p className="text-slate-400 mb-1">Callees ({selected.callees.length})</p>
                          <ul className="space-y-0.5 max-h-28 overflow-y-auto">
                            {selected.callees.map((c) => <li key={c} className="font-mono text-xs text-green-300">{c}</li>)}
                          </ul>
                        </div>
                      )}

                      {(selected.xrefs_from.length > 0 || selected.xrefs_to.length > 0) && (
                        <div>
                          <p className="text-slate-400 mb-1">Cross-references</p>
                          <p className="text-xs text-slate-400">From: {selected.xrefs_from.length} &nbsp;|&nbsp; To: {selected.xrefs_to.length}</p>
                        </div>
                      )}

                      {/* Neighborhood mini-graph */}
                      <div>
                        <p className="text-slate-400 mb-1">Neighborhood</p>
                        <FunctionNeighborhoodView
                          selected={selected}
                          allFunctions={allFunctionsMap}
                          onSelectFunction={handleSelectFunction}
                        />
                      </div>

                      {selected.decompiled_preview ? (
                        <div>
                          <p className="text-slate-400 mb-1">Decompiled preview</p>
                          <pre className="max-h-64 overflow-y-auto rounded bg-slate-900 p-2 text-xs text-slate-300 whitespace-pre-wrap border border-slate-700">
                            {selected.decompiled_preview}
                          </pre>
                        </div>
                      ) : (
                        <p className="text-xs text-slate-500">No decompiled preview — run Ghidra analysis to populate.</p>
                      )}

                      <Button className="w-full py-1" onClick={() => onExplain(selected.id)}>
                        Explain{selected.decompiled_preview ? " (with decompiled context)" : ""}
                      </Button>
                    </div>
                  )}
                </Card>

                {explainMutation.error ? <ErrorState message={explainMutation.error} /> : null}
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
              </div>
            </div>
          )}

          {/* ── CALL GRAPH TAB ───────────────────────────────────────── */}
          {activeTab === "callgraph" && (
            <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
              <Card title="Call Graph">
                <CallGraphView
                  artifactId={artifactId}
                  onSelectFunction={handleSelectFunction}
                  selectedId={selected?.id}
                />
              </Card>

              <div className="space-y-4">
                <Card title="Function detail">
                  {!selected ? (
                    <EmptyState title="Select a node" description="Click a node in the call graph to view function details." />
                  ) : (
                    <div className="space-y-3 text-sm text-slate-200">
                      <dl className="space-y-1.5">
                        <div className="flex gap-2"><dt className="text-slate-400 w-20 shrink-0">Name</dt><dd className="break-all">{selected.name}</dd></div>
                        <div className="flex gap-2"><dt className="text-slate-400 w-20 shrink-0">Risk</dt><dd><RiskBadge score={selected.risk_score} /></dd></div>
                        <div className="flex gap-2"><dt className="text-slate-400 w-20 shrink-0">Source</dt><dd>{selected.source}</dd></div>
                      </dl>

                      <div>
                        <p className="text-slate-400 mb-1">Neighborhood</p>
                        <FunctionNeighborhoodView
                          selected={selected}
                          allFunctions={allFunctionsMap}
                          onSelectFunction={handleSelectFunction}
                        />
                      </div>

                      {selected.decompiled_preview && (
                        <div>
                          <p className="text-slate-400 mb-1">Decompiled preview</p>
                          <pre className="max-h-48 overflow-y-auto rounded bg-slate-900 p-2 text-xs text-slate-300 whitespace-pre-wrap border border-slate-700">
                            {selected.decompiled_preview}
                          </pre>
                        </div>
                      )}

                      <Button className="w-full py-1" onClick={() => onExplain(selected.id)}>
                        Explain{selected.decompiled_preview ? " (with decompiled context)" : ""}
                      </Button>
                    </div>
                  )}
                </Card>

                {explainMutation.error ? <ErrorState message={explainMutation.error} /> : null}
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
              </div>
            </div>
          )}

          {/* ── XREFS TAB ────────────────────────────────────────────── */}
          {activeTab === "xrefs" && (
            <Card title="Cross-references">
              <XrefsView artifactId={artifactId} />
            </Card>
          )}
        </>
      ) : null}
    </PageContainer>
  );
}

