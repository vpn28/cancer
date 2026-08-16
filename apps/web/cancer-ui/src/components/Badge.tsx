import type { PropsWithChildren } from "react";

interface BadgeProps {
  tone?: "neutral" | "success" | "warning" | "danger" | "accent";
}

export function Badge({ tone = "neutral", children }: PropsWithChildren<BadgeProps>) {
  const tones = {
    neutral: "bg-slate-700/50 text-slate-200 border-slate-600",
    success: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
    warning: "bg-amber-500/15 text-amber-300 border-amber-500/35",
    danger: "bg-red-500/15 text-red-300 border-red-500/35",
    accent: "bg-cyan-500/15 text-cyan-300 border-cyan-500/35",
  };

  return <span className={`inline-flex rounded-full border px-2 py-0.5 text-xs ${tones[tone]}`}>{children}</span>;
}
