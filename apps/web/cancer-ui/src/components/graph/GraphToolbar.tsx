
type RiskFilter = "all" | "high" | "medium" | "low";
type SourceFilter = "all" | "basic" | "rabin2" | "ghidra";

interface Props {
  search: string;
  onSearch: (v: string) => void;
  riskFilter: RiskFilter;
  onRiskFilter: (v: RiskFilter) => void;
  sourceFilter: SourceFilter;
  onSourceFilter: (v: SourceFilter) => void;
  onlyDecompiled: boolean;
  onOnlyDecompiled: (v: boolean) => void;
  onFitView: () => void;
}

const RISK_OPTIONS: { value: RiskFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "high", label: "High (61+)" },
  { value: "medium", label: "Medium (31–60)" },
  { value: "low", label: "Low (0–30)" },
];

const SOURCE_OPTIONS: { value: SourceFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "basic", label: "basic" },
  { value: "rabin2", label: "rabin2" },
  { value: "ghidra", label: "ghidra" },
];

export default function GraphToolbar({
  search,
  onSearch,
  riskFilter,
  onRiskFilter,
  sourceFilter,
  onSourceFilter,
  onlyDecompiled,
  onOnlyDecompiled,
  onFitView,
}: Props) {
  return (
    <div className="flex flex-wrap items-center gap-3 pb-3 text-sm">
      <input
        type="search"
        placeholder="Filter nodes…"
        value={search}
        onChange={(e) => onSearch(e.target.value)}
        className="h-7 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-600 w-40"
      />

      <label className="text-slate-400 text-xs">Risk:</label>
      <select
        value={riskFilter}
        onChange={(e) => onRiskFilter(e.target.value as RiskFilter)}
        className="h-7 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-600"
      >
        {RISK_OPTIONS.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>

      <label className="text-slate-400 text-xs">Source:</label>
      <select
        value={sourceFilter}
        onChange={(e) => onSourceFilter(e.target.value as SourceFilter)}
        className="h-7 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-600"
      >
        {SOURCE_OPTIONS.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>

      <label className="flex items-center gap-1 text-xs text-slate-400 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={onlyDecompiled}
          onChange={(e) => onOnlyDecompiled(e.target.checked)}
          className="accent-cyan-500"
        />
        Decompiled only
      </label>

      <button
        className="ml-auto px-3 py-1 text-xs bg-slate-800 text-slate-300 rounded border border-slate-700 hover:bg-slate-700 transition"
        onClick={onFitView}
      >
        Fit view
      </button>
    </div>
  );
}
