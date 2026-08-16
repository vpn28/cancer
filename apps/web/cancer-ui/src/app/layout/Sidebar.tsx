import { NavLink } from "react-router-dom";

import { NAV_ITEMS } from "../../lib/constants";

export function Sidebar() {
  return (
    <aside className="border-r border-slate-800/70 bg-slate-950/80 p-4 backdrop-blur lg:p-5">
      <div className="mb-6 rounded-xl border border-slate-800 bg-slate-900/60 p-4 shadow-panel">
        <p className="text-xs uppercase tracking-[0.2em] text-accent-cyan">Cancer</p>
        <h1 className="mt-2 text-xl font-semibold">♋ Research Cockpit</h1>
        <p className="mt-2 text-sm text-text-muted">From binary to evidence-backed vulnerability insight.</p>
      </div>

      <nav className="space-y-1">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) =>
              `block rounded-lg px-3 py-2 text-sm transition ${
                isActive
                  ? "bg-cyan-500/10 text-accent-cyan"
                  : "text-slate-300 hover:bg-slate-800/80 hover:text-white"
              }`
            }
          >
            {item.label}
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}
