import { useMemo, useState } from "react";
import { api } from "../../lib/api";
import { useApi } from "../../lib/hooks";
import type { XrefRecord } from "../../lib/types";

interface Props {
  artifactId: string;
}

export default function XrefsView({ artifactId }: Props) {
  const { data, loading, error } = useApi(() => api.getXrefs(artifactId), [artifactId]);
  const [filter, setFilter] = useState("");

  const filtered = useMemo(() => {
    if (!data?.xrefs) return [];
    const lo = filter.toLowerCase();
    if (!lo) return data.xrefs;
    return data.xrefs.filter(
      (x) =>
        x.source.toLowerCase().includes(lo) ||
        x.target.toLowerCase().includes(lo) ||
        x.kind.toLowerCase().includes(lo),
    );
  }, [data?.xrefs, filter]);

  if (loading) return <div className="text-slate-400 text-sm p-4">Loading cross-references…</div>;
  if (error) return <div className="text-red-400 text-sm p-4">Error: {error}</div>;
  if (!data || data.xrefs.length === 0) {
    return (
      <div className="text-slate-400 text-sm p-6 text-center">
        No cross-reference data available.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <input
          type="search"
          placeholder="Filter xrefs…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="h-7 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-600 w-52"
        />
        <span className="text-xs text-slate-500">
          {filtered.length} / {data.xrefs.length} entries · source: {data.source}
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="text-left py-1 pr-4 font-medium">Source</th>
              <th className="text-left py-1 pr-4 font-medium">Target</th>
              <th className="text-left py-1 font-medium">Kind</th>
            </tr>
          </thead>
          <tbody>
            {filtered.slice(0, 500).map((x: XrefRecord, i: number) => (
              <tr key={i} className="border-b border-slate-900 hover:bg-slate-900/50">
                <td className="py-1 pr-4 font-mono text-slate-300 max-w-[280px] truncate">
                  {x.source}
                </td>
                <td className="py-1 pr-4 font-mono text-slate-300 max-w-[280px] truncate">
                  {x.target}
                </td>
                <td className="py-1 text-slate-400">{x.kind}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length > 500 && (
          <div className="text-xs text-slate-500 pt-2">
            Showing first 500 of {filtered.length} matches. Refine filter to see more.
          </div>
        )}
      </div>
    </div>
  );
}
