const STYLES: Record<string, string> = {
  critical: "bg-red-500/15 text-red-300 ring-red-500/40",
  high: "bg-orange-500/15 text-orange-300 ring-orange-500/40",
  medium: "bg-amber-400/10 text-amber-200 ring-amber-400/30",
  low: "bg-slate-500/15 text-slate-300 ring-slate-500/30",
};

export default function SeverityBadge({ label, score }: { label: string; score?: number }) {
  const style = STYLES[label] ?? STYLES.low;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${style}`}>
      {score !== undefined && <span className="tabular-nums font-semibold">{score}</span>}
      <span className="capitalize">{label}</span>
    </span>
  );
}
