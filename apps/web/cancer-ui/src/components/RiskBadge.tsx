import { Badge } from "./Badge";

interface RiskBadgeProps {
  score: number;
}

export function RiskBadge({ score }: RiskBadgeProps) {
  if (score >= 70) return <Badge tone="danger">High {score}</Badge>;
  if (score >= 35) return <Badge tone="warning">Medium {score}</Badge>;
  return <Badge tone="success">Low {score}</Badge>;
}
