export function ErrorState({ message }: { message: string }) {
  return (
    <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-3 text-sm text-red-200">
      <p className="font-semibold">Request error</p>
      <p className="mt-1 whitespace-pre-wrap">{message}</p>
    </div>
  );
}
