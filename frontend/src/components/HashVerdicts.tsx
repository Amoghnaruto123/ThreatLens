"use client";

import { useState } from "react";
import { api } from "@/lib/api";

type MalwareBazaar = {
  found: boolean;
  signature?: string | null;
  file_type?: string | null;
  file_name?: string | null;
  first_seen?: string | null;
  vendors?: { vendor: string; verdict: string }[];
  verdict_ratio?: { flagged: number; assessed: number; vendors: number };
  av_detection?: { matched: number; scanned: number } | null;
};
type Lookup = { hash: string; malwarebazaar: MalwareBazaar | null; error: string | null };

const VERDICT_LABEL: Record<string, string> = { clean: "no detection", unknown: "no verdict" };

const VERDICT_STYLE: Record<string, string> = {
  malicious: "bg-red-500/15 text-red-200",
  suspicious: "bg-amber-400/15 text-amber-200",
  clean: "bg-emerald-500/15 text-emerald-200",
  unknown: "bg-slate-800 text-slate-400",
};

export default function HashVerdicts({ hash }: { hash: string }) {
  const [result, setResult] = useState<Lookup | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const check = async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(await api<Lookup>(`/hash/${encodeURIComponent(hash)}`));
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Lookup failed");
    } finally {
      setBusy(false);
    }
  };

  const mb = result?.malwarebazaar;
  const ratio = mb?.verdict_ratio;
  return (
    <div className="mb-5 rounded-md border border-slate-800 bg-slate-900/60 p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Detection engines</h3>
        <button
          onClick={() => void check()}
          disabled={busy}
          className="rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-50"
        >
          {busy ? "Checking..." : result ? "Re-check" : "Check MalwareBazaar"}
        </button>
      </div>
      {error && <p className="mt-2 text-xs text-red-300">{error}</p>}
      {result?.error && <p className="mt-2 text-xs text-amber-300">{result.error}</p>}
      {mb && !mb.found && (
        <p className="mt-2 text-xs text-slate-400">Not in MalwareBazaar. That is not proof the file is safe.</p>
      )}
      {mb?.found && (
        <div className="mt-2 space-y-2">
          <p className="text-sm text-slate-200">
            {mb.signature ?? "Unattributed"} / {mb.file_type ?? "unknown type"}
            {mb.file_name ? ` / ${mb.file_name}` : ""}
          </p>
          {ratio && ratio.assessed > 0 && (
            <div>
              <p className="text-xs text-slate-300">
                {ratio.flagged} of {ratio.assessed} analysis engines flag it as malicious or suspicious
                {ratio.vendors > ratio.assessed ? ` (${ratio.vendors - ratio.assessed} gave no readable verdict)` : ""}
              </p>
              <div className="mt-1 h-1.5 rounded bg-slate-800">
                <div className="h-1.5 rounded bg-red-400" style={{ width: `${(ratio.flagged / ratio.assessed) * 100}%` }} />
              </div>
            </div>
          )}
          {mb.av_detection && (
            <p className="text-xs text-slate-300">
              ReversingLabs antivirus: {mb.av_detection.matched} of {mb.av_detection.scanned} scanners detect it
            </p>
          )}
          <div className="flex flex-wrap gap-1">
            {mb.vendors?.map((v) => (
              <span key={v.vendor} className={`rounded px-1.5 py-0.5 text-[11px] ${VERDICT_STYLE[v.verdict] ?? VERDICT_STYLE.unknown}`}>
                {v.vendor}: {VERDICT_LABEL[v.verdict] ?? v.verdict}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
