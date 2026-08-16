export default function GraphLegend() {
  return (
    <div className="flex flex-wrap gap-4 text-xs text-slate-400 mt-2 px-1">
      <span className="font-medium text-slate-300 mr-1">Risk:</span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 h-3 rounded-sm bg-[#1e293b] border border-slate-600" />
        Low (0–30)
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 h-3 rounded-sm bg-[#78350f] border border-slate-600" />
        Medium (31–60)
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 h-3 rounded-sm bg-[#7f1d1d] border border-slate-600" />
        High (61–100)
      </span>
      <span className="ml-3 font-medium text-slate-300 mr-1">Source:</span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 h-3 rounded-sm border border-slate-600" />
        basic
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 h-3 rounded-sm border border-blue-600" />
        rabin2
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 h-3 rounded-sm border border-purple-600" />
        ghidra
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 h-3 rounded-sm border-2 border-cyan-400" />
        selected
      </span>
    </div>
  );
}
