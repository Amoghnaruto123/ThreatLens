"use client";

import { useState } from "react";
import { api } from "@/lib/api";

type Analysis = {
  domain: string;
  verdict: string;
  reasons: { level: string; text: string }[];
  urls_in_feeds: number;
  sample_urls: string[];
  registration: { status: string; registered_domain?: string; created?: string | null; registrar?: string | null; age_days?: number | null };
  note: string | null;
  context: string | null;
};

const VERDICT_STYLE: Record<string, string> = {
  malicious: "bg-red-500/15 text-red-200 ring-red-500/40",
  suspicious: "bg-amber-400/15 text-amber-200 ring-amber-400/30",
  "no known threat": "bg-slate-700/40 text-slate-300 ring-slate-600/40",
};

function hostOf(value: string, type: string): string | null {
  if (type === "domain") return value;
  if (type !== "url") return null;
  try {
    const host = new URL(value).hostname;
    return /^[0-9.]+$/.test(host) || host.includes(":") || host.startsWith("[") ? null : host;
  } catch {
    return null;
  }
}

export default function DomainAnalysis({ value, type }: { value: string; type: string }) {
  const [result, setResult] = useState<Analysis | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const host = hostOf(value, type);
  if (!host) return null;

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(await api<Analysis>(`/domains/${encodeURIComponent(host)}/analysis`));
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Analysis failed");
    } finally {
      setBusy(false);
    }
  };

  const reg = result?.registration;
  return (
    <div className="mb-5 rounded-md border border-slate-800 bg-slate-900/60 p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Domain analysis</h3>
        <button
          onClick={() => void run()}
          disabled={busy}
          className="max-w-[60%] truncate rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          title={host}
        >
          {busy ? "Analysing..." : `Analyse ${host}`}
        </button>
      </div>
      {error && <p className="mt-2 text-xs text-red-300">{error}</p>}
      {result && (
        <div className="mt-2 space-y-2">
          <span className={`inline-block rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${VERDICT_STYLE[result.verdict] ?? VERDICT_STYLE["no known threat"]}`}>
            {result.verdict}
          </span>
          {result.reasons.length > 0 && (
            <ul className="space-y-1">
              {result.reasons.map((r, i) => (
                <li key={i} className="text-xs text-slate-300">
                  <span className={r.level === "malicious" ? "text-red-300" : "text-amber-300"}>{r.level}:</span> {r.text}
                </li>
              ))}
            </ul>
          )}
          {result.context && <p className="text-xs text-sky-300">{result.context}</p>}
          {result.note && <p className="text-xs text-slate-400">{result.note}</p>}
          <p className="text-xs text-slate-400">
            {reg?.status === "success"
              ? `Registered ${reg.created ? reg.created.slice(0, 10) : "date unknown"}${reg.age_days != null ? ` (${reg.age_days} days ago)` : ""}${reg.registrar ? ` via ${reg.registrar}` : ""}${reg.registered_domain && reg.registered_domain !== result.domain ? ` as ${reg.registered_domain}` : ""}`
              : "Registration data unavailable from RDAP"}
          </p>
          {result.sample_urls.length > 0 && (
            <div>
              <p className="text-xs text-slate-400">{result.urls_in_feeds} URL(s) on this host in the feeds, for example:</p>
              <ul className="mt-1 space-y-0.5">
                {result.sample_urls.map((u) => (
                  <li key={u} className="truncate font-mono text-[11px] text-slate-300" title={u}>
                    {u}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
