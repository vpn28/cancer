import { useMemo, useState } from "react";
import { api } from "../../lib/api";
import { useApi } from "../../lib/hooks";
import type { CallGraphNode, FunctionRead } from "../../lib/types";
import GraphCanvas from "./GraphCanvas";
import GraphLegend from "./GraphLegend";
import GraphToolbar from "./GraphToolbar";
import { computeForceLayout } from "./graphLayout";

const MAX_NODES = 150;
const CANVAS_W = 780;
const CANVAS_H = 500;

type RiskFilter = "all" | "high" | "medium" | "low";
type SourceFilter = "all" | "basic" | "rabin2" | "ghidra";

interface Props {
  artifactId: string;
  onSelectFunction?: (fn: FunctionRead | null) => void;
  selectedId?: string | null;
}

function matchesRisk(score: number | undefined, filter: RiskFilter): boolean {
  if (filter === "all") return true;
  const s = score ?? 0;
  if (filter === "high") return s > 60;
  if (filter === "medium") return s >= 31 && s <= 60;
  return s <= 30;
}

export default function CallGraphView({ artifactId, onSelectFunction, selectedId }: Props) {
  const { data, loading, error } = useApi(() => api.getCallGraph(artifactId), [artifactId]);

  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all");
  const [onlyDecompiled, setOnlyDecompiled] = useState(false);


  // Build id → node lookup
  const nodeById = useMemo(() => {
    const m = new Map<string, CallGraphNode>();
    for (const n of data?.nodes ?? []) m.set(n.id, n);
    return m;
  }, [data?.nodes]);

  // Apply filters
  const filteredNodes = useMemo(() => {
    const lo = search.toLowerCase();
    let nodes = data?.nodes ?? [];
    if (lo) nodes = nodes.filter((n) => n.name.toLowerCase().includes(lo));
    if (riskFilter !== "all") nodes = nodes.filter((n) => matchesRisk(n.risk_score, riskFilter));
    if (sourceFilter !== "all") nodes = nodes.filter((n) => n.source === sourceFilter);
    if (onlyDecompiled) nodes = nodes.filter((n) => n.has_decompiled);
    return nodes;
  }, [data?.nodes, search, riskFilter, sourceFilter, onlyDecompiled]);

  const truncated = filteredNodes.length > MAX_NODES;
  const visibleNodes = truncated ? filteredNodes.slice(0, MAX_NODES) : filteredNodes;
  const visibleIdSet = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(
    () => (data?.edges ?? []).filter((e) => visibleIdSet.has(e.source) && visibleIdSet.has(e.target)),
    [data?.edges, visibleIdSet],
  );

  // Layout — recomputed when visible set changes
  const layoutNodes = useMemo(
    () => computeForceLayout(visibleNodes.map((n) => n.id), visibleEdges, CANVAS_W, CANVAS_H),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [visibleIdSet, visibleEdges],
  );

  const nodeMeta = useMemo(
    () =>
      visibleNodes.map((n) => ({
        id: n.id,
        label: n.name,
        riskScore: n.risk_score,
        source: n.source,
      })),
    [visibleNodes],
  );

  if (loading) return <div className="text-slate-400 text-sm p-4">Loading call graph…</div>;
  if (error) return <div className="text-red-400 text-sm p-4">Error: {error}</div>;
  if (!data || data.nodes.length === 0) {
    return (
      <div className="text-slate-400 text-sm p-6 text-center">
        No call graph data available. Run analysis first.
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {data.source === "basic" && (
        <div className="text-xs text-amber-400 bg-amber-950/30 border border-amber-900/50 rounded px-3 py-2">
          Showing lightweight function data. Run Ghidra for enriched call graph.
        </div>
      )}
      {data.warnings.map((w, i) => (
        <div key={i} className="text-xs text-amber-400 bg-amber-950/30 border border-amber-900/50 rounded px-3 py-2">
          {w}
        </div>
      ))}
      {truncated && (
        <div className="text-xs text-amber-400 bg-amber-950/30 border border-amber-900/50 rounded px-3 py-2">
          Showing top {MAX_NODES} of {filteredNodes.length} filtered nodes. Refine filters to see more.
        </div>
      )}
      <GraphToolbar
        search={search}
        onSearch={setSearch}
        riskFilter={riskFilter}
        onRiskFilter={setRiskFilter}
        sourceFilter={sourceFilter}
        onSourceFilter={setSourceFilter}
        onlyDecompiled={onlyDecompiled}
        onOnlyDecompiled={setOnlyDecompiled}
        onFitView={() => {}}
      />
      <GraphCanvas
        nodes={layoutNodes}
        nodeMeta={nodeMeta}
        edges={visibleEdges}
        selectedId={selectedId}
        onSelectNode={(id) => {
          const node = nodeById.get(id);
          if (node && onSelectFunction) {
            // Build a minimal FunctionRead-like object from the node
            onSelectFunction({ id: node.id, name: node.name } as FunctionRead);
          }
        }}
        width={CANVAS_W}
        height={CANVAS_H}
      />
      <GraphLegend />
      <div className="text-xs text-slate-500">
        {visibleNodes.length} nodes · {visibleEdges.length} edges · source: {data.source}
      </div>
    </div>
  );
}
