import { useMemo, useState } from "react";
import type { ReactNode } from "react";

import { EmptyState } from "./EmptyState";

export interface Column<T> {
  key: string;
  label: string;
  sortable?: boolean;
  render: (row: T) => ReactNode;
  sortValue?: (row: T) => string | number;
}

interface TableProps<T> {
  columns: Column<T>[];
  rows: T[];
  emptyTitle: string;
  emptyDescription: string;
  searchPlaceholder?: string;
  searchBy?: (row: T) => string;
}

export function Table<T>({ columns, rows, emptyTitle, emptyDescription, searchPlaceholder, searchBy }: TableProps<T>) {
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("asc");

  const filteredRows = useMemo(() => {
    const searched = !query || !searchBy
      ? rows
      : rows.filter((row) => searchBy(row).toLowerCase().includes(query.toLowerCase()));

    if (!sortKey) return searched;
    const column = columns.find((item) => item.key === sortKey);
    if (!column?.sortValue) return searched;

    const sorted = [...searched].sort((a, b) => {
      const left = column.sortValue?.(a);
      const right = column.sortValue?.(b);
      if (left === undefined || right === undefined) return 0;
      if (left === right) return 0;
      return left > right ? 1 : -1;
    });

    return sortDirection === "asc" ? sorted : sorted.reverse();
  }, [columns, query, rows, searchBy, sortDirection, sortKey]);

  const toggleSort = (column: Column<T>) => {
    if (!column.sortable) return;
    if (sortKey === column.key) {
      setSortDirection((current) => (current === "asc" ? "desc" : "asc"));
      return;
    }
    setSortKey(column.key);
    setSortDirection("asc");
  };

  return (
    <div className="space-y-3">
      {searchBy ? (
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder={searchPlaceholder ?? "Search"}
          className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm"
        />
      ) : null}

      {filteredRows.length === 0 ? (
        <EmptyState title={emptyTitle} description={emptyDescription} />
      ) : (
        <div className="overflow-auto rounded-lg border border-slate-800">
          <table className="min-w-full border-collapse text-sm">
            <thead className="bg-slate-900">
              <tr>
                {columns.map((column) => (
                  <th key={column.key} className="px-3 py-2 text-left text-xs uppercase tracking-[0.12em] text-slate-400">
                    {column.sortable ? (
                      <button type="button" className="flex items-center gap-2" onClick={() => toggleSort(column)}>
                        <span>{column.label}</span>
                        {sortKey === column.key ? <span>{sortDirection === "asc" ? "▲" : "▼"}</span> : null}
                      </button>
                    ) : (
                      column.label
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filteredRows.map((row, rowIndex) => (
                <tr key={rowIndex} className="border-t border-slate-800 bg-slate-950/30">
                  {columns.map((column) => (
                    <td key={column.key} className="px-3 py-2 align-top text-slate-200">
                      {column.render(row)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
