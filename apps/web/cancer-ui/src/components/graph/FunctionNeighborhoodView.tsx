import { useMemo } from "react";
import type { FunctionRead } from "../../lib/types";
import GraphCanvas from "./GraphCanvas";
import GraphLegend from "./GraphLegend";
import { computeNeighborhoodLayout } from "./graphLayout";

const CANVAS_W = 700;
const CANVAS_H = 320;

interface Props {
  selected: FunctionRead | null;
  allFunctions: Map<string, FunctionRead>;
  onSelectFunction?: (fn: FunctionRead) => void;
}

export default function FunctionNeighborhoodView({ selected, allFunctions, onSelectFunction }: Props) {
  if (!selected) {
    return (
      <div className="text-slate-500 text-xs p-4 text-center">
        Select a function to view its neighborhood.
      </div>
    );
  }

  // Build lookup: name → FunctionRead (for resolving callers/callees by name)
  const byName = useMemo(() => {
    const m = new Map<string, FunctionRead>();
    for (const fn of allFunctions.values()) m.set(fn.name, fn);
    return m;
  }, [allFunctions]);

  const resolvedCallers = useMemo(
    () => (selected.callers ?? []).map((name) => byName.get(name)).filter(Boolean) as FunctionRead[],
    [selected.callers, byName],
  );

  const resolvedCallees = useMemo(
    () => (selected.callees ?? []).map((name) => byName.get(name)).filter(Boolean) as FunctionRead[],
    [selected.callees, byName],
  );

  const callerIds = resolvedCallers.map((fn) => fn.id);
  const calleeIds = resolvedCallees.map((fn) => fn.id);

  const layoutNodes = useMemo(
    () => computeNeighborhoodLayout(selected.id, callerIds, calleeIds, CANVAS_W, CANVAS_H),
    [selected.id, callerIds, calleeIds],
  );

  const allNodes = [selected, ...resolvedCallers, ...resolvedCallees];
  const nodeMeta = allNodes.map((fn) => ({
    id: fn.id,
    label: fn.name,
    riskScore: fn.risk_score,
    source: fn.source,
  }));

  const edges = [
    ...resolvedCallers.map((fn) => ({ source: fn.id, target: selected.id, kind: "call" as const })),
    ...resolvedCallees.map((fn) => ({ source: selected.id, target: fn.id, kind: "call" as const })),
  ];

  const handleSelectNode = (id: string) => {
    const fn = allFunctions.get(id);
    if (fn && onSelectFunction) onSelectFunction(fn);
  };

  const hasNeighbors = resolvedCallers.length > 0 || resolvedCallees.length > 0;

  return (
    <div className="space-y-2">
      <div className="text-xs text-slate-400 flex gap-4">
        <span>
          <span className="text-slate-300">{resolvedCallers.length}</span> caller{resolvedCallers.length !== 1 ? "s" : ""}
        </span>
        <span>
          <span className="text-slate-300">{resolvedCallees.length}</span> callee{resolvedCallees.length !== 1 ? "s" : ""}
        </span>
      </div>
      {!hasNeighbors ? (
        <div className="text-xs text-slate-500 py-3">No resolved callers or callees for this function.</div>
      ) : (
        <>
          <GraphCanvas
            nodes={layoutNodes}
            nodeMeta={nodeMeta}
            edges={edges}
            selectedId={selected.id}
            onSelectNode={handleSelectNode}
            width={CANVAS_W}
            height={CANVAS_H}
          />
          <GraphLegend />
        </>
      )}
    </div>
  );
}
