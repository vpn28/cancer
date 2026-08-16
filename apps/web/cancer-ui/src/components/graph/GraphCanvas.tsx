import React, { useCallback, useRef, useState } from "react";
import type { LayoutNode } from "./graphLayout";

export interface GraphEdge {
  source: string;
  target: string;
  kind?: string;
}

interface NodeMeta {
  id: string;
  label: string;
  riskScore?: number;
  source?: string;
  selected?: boolean;
}

interface Props {
  nodes: LayoutNode[];
  nodeMeta: NodeMeta[];
  edges: GraphEdge[];
  selectedId?: string | null;
  onSelectNode?: (id: string) => void;
  width?: number;
  height?: number;
  onFitView?: () => void;
}

/**
 * Returns a fill colour based on risk score (0-100).
 */
function riskFill(score?: number): string {
  if (score == null || score <= 30) return "#1e293b"; // slate-800
  if (score <= 60) return "#78350f"; // amber-900
  return "#7f1d1d"; // red-900
}

/**
 * Returns a stroke colour based on source.
 */
function sourceBorderColor(source?: string): string {
  if (source === "ghidra") return "#7c3aed"; // purple-600
  if (source === "rabin2") return "#2563eb"; // blue-600
  return "#475569"; // slate-600
}

export default function GraphCanvas({
  nodes,
  nodeMeta,
  edges,
  selectedId,
  onSelectNode,
  width = 800,
  height = 500,
  onFitView,
}: Props) {
  const svgRef = useRef<SVGSVGElement>(null);
  const [transform, setTransform] = useState({ x: 0, y: 0, scale: 1 });
  const [dragging, setDragging] = useState(false);
  const dragOrigin = useRef({ mx: 0, my: 0, tx: 0, ty: 0 });

  const metaById = React.useMemo(() => {
    const m = new Map<string, NodeMeta>();
    for (const nm of nodeMeta) m.set(nm.id, nm);
    return m;
  }, [nodeMeta]);

  const layoutById = React.useMemo(() => {
    const m = new Map<string, LayoutNode>();
    for (const n of nodes) m.set(n.id, n);
    return m;
  }, [nodes]);

  const handleWheel = useCallback(
    (e: React.WheelEvent<SVGSVGElement>) => {
      e.preventDefault();
      const factor = e.deltaY > 0 ? 0.9 : 1.1;
      const rect = svgRef.current?.getBoundingClientRect();
      if (!rect) return;
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      setTransform((t) => {
        const newScale = Math.max(0.1, Math.min(8, t.scale * factor));
        const scaleDiff = newScale - t.scale;
        return {
          x: t.x - mx * scaleDiff,
          y: t.y - my * scaleDiff,
          scale: newScale,
        };
      });
    },
    [],
  );

  const handleMouseDown = useCallback((e: React.MouseEvent<SVGSVGElement>) => {
    // Only pan on svg background, not on nodes
    if ((e.target as Element).closest(".graph-node")) return;
    setDragging(true);
    dragOrigin.current = {
      mx: e.clientX,
      my: e.clientY,
      tx: transform.x,
      ty: transform.y,
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [transform]);

  const handleMouseMove = useCallback(
    (e: React.MouseEvent<SVGSVGElement>) => {
      if (!dragging) return;
      const dx = e.clientX - dragOrigin.current.mx;
      const dy = e.clientY - dragOrigin.current.my;
      setTransform((t) => ({ ...t, x: dragOrigin.current.tx + dx, y: dragOrigin.current.ty + dy }));
    },
    [dragging],
  );

  const handleMouseUp = useCallback(() => setDragging(false), []);

  const handleFitView = useCallback(() => {
    if (nodes.length === 0) return;
    const xs = nodes.map((n) => n.x);
    const ys = nodes.map((n) => n.y);
    const minX = Math.min(...xs);
    const minY = Math.min(...ys);
    const maxX = Math.max(...nodes.map((n) => n.x + n.width));
    const maxY = Math.max(...nodes.map((n) => n.y + n.height));
    const graphW = maxX - minX;
    const graphH = maxY - minY;
    const scaleX = (width - 40) / graphW;
    const scaleY = (height - 40) / graphH;
    const scale = Math.max(0.1, Math.min(4, Math.min(scaleX, scaleY)));
    const tx = (width - graphW * scale) / 2 - minX * scale;
    const ty = (height - graphH * scale) / 2 - minY * scale;
    setTransform({ x: tx, y: ty, scale });
    onFitView?.();
  }, [nodes, width, height, onFitView]);

  return (
    <div className="relative">
      <svg
        ref={svgRef}
        width={width}
        height={height}
        className="rounded-lg border border-slate-800 bg-slate-950 select-none"
        style={{ cursor: dragging ? "grabbing" : "grab" }}
        onWheel={handleWheel}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
      >
        <defs>
          <marker
            id="arrowhead"
            markerWidth="8"
            markerHeight="6"
            refX="8"
            refY="3"
            orient="auto"
          >
            <polygon points="0 0, 8 3, 0 6" fill="#475569" />
          </marker>
        </defs>

        <g transform={`translate(${transform.x},${transform.y}) scale(${transform.scale})`}>
          {/* Edges */}
          {edges.map((e, i) => {
            const src = layoutById.get(e.source);
            const tgt = layoutById.get(e.target);
            if (!src || !tgt) return null;
            const x1 = src.x + src.width / 2;
            const y1 = src.y + src.height / 2;
            const x2 = tgt.x + tgt.width / 2;
            const y2 = tgt.y + tgt.height / 2;
            const cpx = (x1 + x2) / 2;
            return (
              <path
                key={i}
                d={`M ${x1} ${y1} C ${cpx} ${y1}, ${cpx} ${y2}, ${x2} ${y2}`}
                stroke="#475569"
                strokeWidth={1.5}
                fill="none"
                opacity={0.6}
                markerEnd="url(#arrowhead)"
              />
            );
          })}

          {/* Nodes */}
          {nodes.map((n) => {
            const meta = metaById.get(n.id);
            const isSelected = n.id === selectedId;
            const fill = riskFill(meta?.riskScore);
            const border = isSelected ? "#22d3ee" : sourceBorderColor(meta?.source);
            const strokeW = isSelected ? 2.5 : 1.5;
            const labelText = meta?.label ?? n.id;
            const truncated =
              labelText.length > 18 ? labelText.slice(0, 17) + "…" : labelText;
            return (
              <g
                key={n.id}
                className="graph-node"
                transform={`translate(${n.x},${n.y})`}
                onClick={() => onSelectNode?.(n.id)}
                style={{ cursor: "pointer" }}
              >
                <rect
                  width={n.width}
                  height={n.height}
                  rx={5}
                  fill={fill}
                  stroke={border}
                  strokeWidth={strokeW}
                />
                <text
                  x={n.width / 2}
                  y={n.height / 2 + 4}
                  textAnchor="middle"
                  fontSize={11}
                  fill={isSelected ? "#22d3ee" : "#e2e8f0"}
                  fontFamily="ui-monospace, monospace"
                >
                  {truncated}
                </text>
              </g>
            );
          })}
        </g>
      </svg>

      {/* Controls overlay */}
      <div className="absolute bottom-2 right-2 flex gap-1">
        <button
          className="px-2 py-1 text-xs bg-slate-800 text-slate-300 rounded border border-slate-700 hover:bg-slate-700 transition"
          onClick={handleFitView}
          title="Fit to view"
        >
          Fit
        </button>
        <button
          className="px-2 py-1 text-xs bg-slate-800 text-slate-300 rounded border border-slate-700 hover:bg-slate-700 transition"
          onClick={() => setTransform({ x: 0, y: 0, scale: 1 })}
          title="Reset view"
        >
          1:1
        </button>
      </div>
    </div>
  );
}
