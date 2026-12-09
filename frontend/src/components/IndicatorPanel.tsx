"use client";

import { useEffect, useState } from "react";
import DomainAnalysis from "./DomainAnalysis";
import HashVerdicts from "./HashVerdicts";
import SeverityBadge from "./SeverityBadge";
import { api } from "@/lib/api";
import { pretty, timeAgo } from "@/lib/format";

type IndicatorDetail = {
  id: string;
  value: string;
  type: string;
  severity_score: number;
  confidence: number;
  tlp: string;
  status: string;
  first_seen: string;
  last_seen: string;
  sources: { feed: string; source_confidence: number; reported_at: string; raw: Record<string, unknown> | null }[];
};
type ScoreExplain = { computed: Record<string, number | string | null>; max_points: Record<string, number> };
type Annotations = { tags: string[]; techniques: string[]; notes: { author: string; body: string; created_at: string }[] };

const SCORE_PARTS: [string, string][] = [
  ["confidence", "Confidence"],
  ["recency", "Recency"],
  ["corroboration", "Corroboration"],
  ["reputation", "Source reputation"],
  ["type", "Indicator type"],
  ["enrichment", "AbuseIPDB"],
];

export default function IndicatorPanel({ indicatorId, onClose }: { indicatorId: string; onClose: () => void }) {
  const [data, setData] = useState<{ detail: IndicatorDetail; score: ScoreExplain; notes: Annotations } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      api<IndicatorDetail>(`/indicators/${indicatorId}`),
      api<ScoreExplain>(`/indicators/${indicatorId}/score`),
      api<Annotations>(`/indicators/${indicatorId}/annotations`),
    ])
      .then(([detail, score, notes]) => {
        if (!cancelled) setData({ detail, score, notes });
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : "Could not load indicator");
      });
    return () => {
      cancelled = true;
    };
  }, [indicatorId]);

  return (
    <aside className="fixed inset-0 z-20 overflow-y-auto bg-slate-950 p-5 lg:static lg:w-[400px] lg:shrink-0 lg:rounded-lg lg:border lg:border-slate-800 lg:bg-slate-900/40">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs uppercase tracking-wide text-slate-400">Indicator</p>
          {data && <SeverityBadge label={String(data.score.computed.label)} score={Number(data.score.computed.total)} />}
        </div>
        <button onClick={onClose} className="rounded px-2 py-1 text-sm text-slate-400 hover:bg-slate-800">
          Close
        </button>
      </div>

      {error && <p className="mt-4 text-sm text-red-300">{error}</p>}
      {!data && !error && <p className="mt-4 text-sm text-slate-400">Loading indicator...</p>}

      {data && (
        <div className="mt-4 space-y-5">
          <div>
            <p className="break-all font-mono text-sm text-slate-100">{data.detail.value}</p>
            <p className="mt-1 text-xs text-slate-400">
              {pretty(data.detail.type)} / TLP:{data.detail.tlp.toUpperCase()} / {pretty(data.detail.status)} / first seen{" "}
              {timeAgo(data.detail.first_seen)} / last seen {timeAgo(data.detail.last_seen)}
            </p>
          </div>

          <div>
            <DomainAnalysis value={data.detail.value} type={data.detail.type} />
            {data.detail.type.startsWith("hash_") && <HashVerdicts hash={data.detail.value} />}
            <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Why it scored {String(data.score.computed.total)}</h3>
            <div className="mt-2 space-y-2">
              {SCORE_PARTS.map(([key, label]) => {
                const value = data.score.computed[key];
                const max = data.score.max_points[key] ?? 0;
                if (value === null || value === undefined) {
                  return (
                    <p key={key} className="text-xs text-slate-500">
                      {label}: not enriched (score scaled from the other 80 points)
                    </p>
                  );
                }
                const pct = max ? Math.round((Number(value) / max) * 100) : 0;
                return (
                  <div key={key}>
                    <div className="flex justify-between text-xs text-slate-300">
                      <span>{label}</span>
                      <span className="tabular-nums text-slate-400">
                        {String(value)} / {max}
                      </span>
                    </div>
                    <div className="mt-1 h-1.5 rounded bg-slate-800">
                      <div className="h-1.5 rounded bg-sky-500" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div>
            <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Reported by</h3>
            <ul className="mt-2 space-y-2">
              {data.detail.sources.map((s) => {
                const raw = s.raw ?? {};
                const what = [raw.malware, raw.name, raw.category, raw.threat].find((v) => typeof v === "string" && v) as
                  | string
                  | undefined;
                return (
                  <li key={s.feed} className="rounded-md bg-slate-900 px-3 py-2 text-sm">
                    <div className="flex justify-between">
                      <span className="font-medium">{s.feed}</span>
                      <span className="text-xs text-slate-400">confidence {s.source_confidence}</span>
                    </div>
                    {what && <p className="text-xs text-slate-400">{pretty(what)}</p>}
                  </li>
                );
              })}
            </ul>
          </div>

          {(data.notes.tags.length > 0 || data.notes.techniques.length > 0) && (
            <div>
              <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Tags and ATT&amp;CK</h3>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {data.notes.tags.map((t) => (
                  <span key={t} className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-200">
                    {t}
                  </span>
                ))}
                {data.notes.techniques.map((t) => (
                  <span key={t} className="rounded bg-violet-500/20 px-2 py-0.5 font-mono text-xs text-violet-200">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          )}

          {data.notes.notes.length > 0 && (
            <div>
              <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Analyst notes</h3>
              <ul className="mt-2 space-y-2">
                {data.notes.notes.map((n, i) => (
                  <li key={i} className="rounded-md bg-slate-900 px-3 py-2 text-sm">
                    <p className="text-slate-200">{n.body}</p>
                    <p className="mt-1 text-xs text-slate-500">
                      {n.author} / {timeAgo(n.created_at)}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </aside>
  );
}
