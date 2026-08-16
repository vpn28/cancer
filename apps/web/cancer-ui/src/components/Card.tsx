import type { PropsWithChildren, ReactNode } from "react";

interface CardProps {
  title?: string;
  action?: ReactNode;
}

export function Card({ title, action, children }: PropsWithChildren<CardProps>) {
  return (
    <article className="rounded-xl border border-slate-800 bg-bg-panel p-4 shadow-panel">
      {(title || action) && (
        <header className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
          {action}
        </header>
      )}
      {children}
    </article>
  );
}
