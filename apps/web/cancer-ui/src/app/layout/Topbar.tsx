import { useLocation } from "react-router-dom";

export function Topbar() {
  const location = useLocation();
  const section = location.pathname.split("/").filter(Boolean)[0] ?? "dashboard";

  return (
    <header className="border-b border-slate-800/70 bg-slate-950/80 px-4 py-3 backdrop-blur md:px-6">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-slate-500">Workspace view</p>
          <h2 className="text-lg font-semibold capitalize text-slate-100">{section}</h2>
        </div>
        <div className="rounded-md border border-amber-400/30 bg-amber-400/10 px-3 py-1 text-xs text-amber-300">
          Defensive research only
        </div>
      </div>
    </header>
  );
}
