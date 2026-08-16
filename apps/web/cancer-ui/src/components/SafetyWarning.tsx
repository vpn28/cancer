interface SafetyWarningProps {
  text: string;
}

export function SafetyWarning({ text }: SafetyWarningProps) {
  return (
    <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-sm text-amber-200">
      <p className="font-semibold uppercase tracking-[0.15em]">Safety boundary</p>
      <p className="mt-1">{text}</p>
    </div>
  );
}
