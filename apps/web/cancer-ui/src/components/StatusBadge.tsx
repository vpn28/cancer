import { Badge } from "./Badge";

interface StatusBadgeProps {
  value: string;
}

export function StatusBadge({ value }: StatusBadgeProps) {
  const normalized = value.toLowerCase();
  const tone =
    normalized === "completed" || normalized === "approved"
      ? "success"
      : normalized === "failed" || normalized === "rejected" || normalized === "blocked"
        ? "danger"
        : normalized === "running" || normalized === "investigating"
          ? "accent"
          : normalized === "waiting_approval"
            ? "warning"
            : "neutral";

  return <Badge tone={tone}>{value}</Badge>;
}
