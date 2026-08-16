export function LoadingState({ label = "Loading..." }: { label?: string }) {
  return <p className="text-sm text-text-muted">{label}</p>;
}
