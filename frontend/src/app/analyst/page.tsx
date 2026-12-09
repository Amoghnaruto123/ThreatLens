"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import AppShell, { useMe } from "@/components/AppShell";
import DomainAnalysis from "@/components/DomainAnalysis";
import HashVerdicts from "@/components/HashVerdicts";
import SeverityBadge from "@/components/SeverityBadge";
import { api, type Me } from "@/lib/api";
import { pretty, timeAgo } from "@/lib/format";
import { useRealtime, type RealtimeMessage } from "@/lib/useRealtime";

type Alert = {
  id: number;
  rule_id: number;
  indicator_id: string;
  title: string;
  severity_score: number;
  severity_label: string;
  status: string;
  assignee: string | null;
  created_at: string;
  updated_at: string;
};
type AlertPage = { items: Alert[]; total: number; limit: number; offset: number };
type Kpis = { fresh: number; active: number; critical: number; mine: number };
type Toast = { id: number; text: string; tone: "info" | "ok" | "error" | "alert" };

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
type ScoreExplain = {
  computed: Record<string, number | string | null>;
  max_points: Record<string, number>;
};
type Annotations = { tags: string[]; techniques: string[]; notes: { author: string; body: string; created_at: string }[] };

const TABS = ["new", "acknowledged", "in_progress", "resolved", "closed", ""];
const TAB_LABEL: Record<string, string> = {
  "": "All",
  new: "New",
  acknowledged: "Acknowledged",
  in_progress: "In progress",
  resolved: "Resolved",
  closed: "Closed",
};

type Action = { label: string; body: (me: Me) => Record<string, unknown>; primary?: boolean };
const ACTIONS: Record<string, Action[]> = {
  new: [
    { label: "Acknowledge", body: (me) => ({ status: "acknowledged", assignee: me.username }), primary: true },
    { label: "Dismiss", body: () => ({ status: "closed" }) },
  ],
  acknowledged: [
    { label: "Start", body: () => ({ status: "in_progress" }), primary: true },
    { label: "Dismiss", body: () => ({ status: "closed" }) },
  ],
  in_progress: [{ label: "Resolve", body: () => ({ status: "resolved" }), primary: true }],
  resolved: [
    { label: "Close", body: () => ({ status: "closed" }), primary: true },
    { label: "Reopen", body: () => ({ status: "in_progress" }) },
  ],
  closed: [],
};

export default function AnalystPage() {
  return (
    <AppShell>
      <AlertQueueGate />
    </AppShell>
  );
}

function AlertQueueGate() {
  const me = useMe();
  if (!me.permissions.includes("alerts.manage")) {
    return (
      <div className="p-8">
        <h1 className="text-lg font-semibold">Alert queue</h1>
        <p className="mt-2 text-sm text-slate-400">
          Your role ({pretty(me.role)}) does not include the alert queue.{" "}<a href="/executive" className="text-sky-300 underline underline-offset-2">Open the Executive overview</a>.
        </p>
      </div>
    );
  }
  return <AlertQueue me={me} />;
}

function AlertQueue({ me }: { me: Me }) {
  const [status, setStatus] = useState("new");
  const [queue, setQueue] = useState<AlertPage | null>(null);
  const [kpi, setKpi] = useState<Kpis | null>(null);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [error, setError] = useState<string | null>(null);
  const reloadTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  const toast = useCallback((text: string, tone: Toast["tone"] = "info") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-3), { id, text, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000);
  }, []);

  const load = useCallback(async () => {
    try {
      const filter = status ? `&status=${status}` : "";
      const [q, fresh, active, critical, mine] = await Promise.all([
        api<AlertPage>(`/alerts?limit=100${filter}`),
        api<AlertPage>("/alerts?status=new&limit=1"),
        api<AlertPage>("/alerts?status=in_progress&limit=1"),
        api<AlertPage>("/alerts?label=critical&limit=1"),
        api<AlertPage>(`/alerts?assignee=${encodeURIComponent(me.username)}&limit=1`),
      ]);
      setQueue(q);
      setKpi({ fresh: fresh.total, active: active.total, critical: critical.total, mine: mine.total });
      setSelected((s) => (s ? q.items.find((a) => a.id === s.id) ?? s : s));
      setError(null);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load alerts");
    }
  }, [status, me.username]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- async API fetch; state is only set after the request resolves
    void load();
  }, [load]);

  const onMessage = useCallback(
    (m: RealtimeMessage) => {
      if (m.data.type === "alert.created") {
        toast(`New ${String(m.data.severity_label)} alert: ${String(m.data.title)}`, m.data.severity_label === "critical" ? "alert" : "info");
      } else if (m.data.type === "alert.batch") {
        toast(`${String(m.data.count)} new alerts raised`);
      }
      clearTimeout(reloadTimer.current);
      reloadTimer.current = setTimeout(() => void load(), 400);
    },
    [load, toast],
  );
  const live = useRealtime(["alerts.stream"], onMessage);

  const act = async (alert: Alert, action: Action) => {
    setBusy(alert.id);
    try {
      await api(`/alerts/${alert.id}`, { method: "PATCH", body: JSON.stringify(action.body(me)) });
      toast(`${action.label}: alert #${alert.id}`, "ok");
      await load();
    } catch (e: unknown) {
      toast(e instanceof Error ? e.message : "Action failed", "error");
    } finally {
      setBusy(null);
    }
  };

  const escalate = async (alert: Alert) => {
    setBusy(alert.id);
    try {
      const incident = await api<{ id: number }>(`/alerts/${alert.id}/escalate`, { method: "POST" });
      toast(`Opened incident #${incident.id} from alert #${alert.id}`, "ok");
      await load();
    } catch (e: unknown) {
      toast(e instanceof Error ? e.message : "Escalation failed", "error");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="flex h-screen flex-col">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-6 py-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Alert queue</h1>
          <p className="text-sm text-slate-400">Highest severity first. New alerts arrive live.</p>
        </div>
        <span className={`flex items-center gap-2 text-xs ${live ? "text-emerald-300" : "text-slate-500"}`}>
          <span className={`h-2 w-2 rounded-full ${live ? "bg-emerald-400" : "bg-slate-600"}`} />
          {live ? "Live" : "Reconnecting"}
        </span>
      </header>

      <section className="grid grid-cols-2 gap-3 px-6 pt-4 lg:grid-cols-4">
        <Kpi label="New alerts" value={kpi?.fresh} />
        <Kpi label="In progress" value={kpi?.active} />
        <Kpi label="Critical alerts" value={kpi?.critical} tone="critical" />
        <Kpi label="Assigned to me" value={kpi?.mine} />
      </section>

      <div className="flex gap-1 overflow-x-auto px-6 pt-4">
        {TABS.map((t) => (
          <button
            key={t || "all"}
            onClick={() => setStatus(t)}
            className={`whitespace-nowrap rounded-md px-3 py-1.5 text-sm ${
              status === t ? "bg-slate-800 text-slate-100" : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
            }`}
          >
            {TAB_LABEL[t]}
          </button>
        ))}
      </div>

      {error && (
        <p className="mx-6 mt-3 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</p>
      )}

      <div className="flex min-h-0 flex-1 gap-4 px-6 py-4">
        <div className="min-w-0 flex-1 overflow-auto rounded-lg border border-slate-800">
          <table className="w-full min-w-[720px] text-left text-sm">
            <thead className="sticky top-0 bg-slate-900 text-xs uppercase tracking-wide text-slate-400">
              <tr>
                <th className="w-36 px-4 py-2.5 font-medium">Severity</th>
                <th className="px-4 py-2.5 font-medium">Alert</th>
                <th className="w-32 px-4 py-2.5 font-medium">Status</th>
                <th className="w-28 px-4 py-2.5 font-medium">Assignee</th>
                <th className="w-px whitespace-nowrap px-4 py-2.5 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {queue?.items.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => setSelected(a)}
                  className={`cursor-pointer hover:bg-slate-900/70 ${selected?.id === a.id ? "bg-slate-900" : ""}`}
                >
                  <td className="px-4 py-2.5">
                    <SeverityBadge label={a.severity_label} score={a.severity_score} />
                  </td>
                  <td className="max-w-0 px-4 py-2.5">
                    <p className="truncate font-mono text-[13px] text-slate-200" title={a.title}>
                      {a.title}
                    </p>
                    <p className="text-xs text-slate-500">
                      #{a.id} / {timeAgo(a.created_at)}
                    </p>
                  </td>
                  <td className="px-4 py-2.5 capitalize text-slate-300">{pretty(a.status)}</td>
                  <td className="px-4 py-2.5 text-slate-400">{a.assignee ?? "-"}</td>
                  <td className="px-4 py-2.5">
                    <div className="flex justify-end gap-1.5" onClick={(e) => e.stopPropagation()}>
                      {ACTIONS[a.status].map((action) => (
                        <button
                          key={action.label}
                          disabled={busy === a.id}
                          onClick={() => void act(a, action)}
                          className={`rounded px-2 py-1 text-xs disabled:opacity-50 ${
                            action.primary ? "bg-sky-600 text-white hover:bg-sky-500" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                          }`}
                        >
                          {action.label}
                        </button>
                      ))}
                      {a.status !== "closed" && a.status !== "resolved" && (
                        <button
                          disabled={busy === a.id}
                          onClick={() => void escalate(a)}
                          className="rounded bg-red-600/80 px-2 py-1 text-xs text-white hover:bg-red-500 disabled:opacity-50"
                        >
                          Escalate
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {queue && queue.items.length === 0 && (
            <p className="px-4 py-10 text-center text-sm text-slate-500">
              No {status ? TAB_LABEL[status].toLowerCase() : ""} alerts.
            </p>
          )}
          {queue && queue.total > queue.items.length && (
            <p className="border-t border-slate-800 px-4 py-2 text-xs text-slate-500">
              Showing the top {queue.items.length} of {queue.total}.
            </p>
          )}
        </div>
        {selected && <DetailPanel key={selected.id} alert={selected} onClose={() => setSelected(null)} />}
      </div>

      <div className="pointer-events-none fixed bottom-4 right-4 z-30 flex w-80 flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`rounded-md border px-3 py-2 text-sm shadow-lg ${
              t.tone === "error"
                ? "border-red-500/50 bg-red-950 text-red-100"
                : t.tone === "alert"
                  ? "border-red-500/60 bg-red-900 text-red-50"
                  : t.tone === "ok"
                    ? "border-emerald-500/40 bg-emerald-950 text-emerald-100"
                    : "border-slate-700 bg-slate-900 text-slate-100"
            }`}
          >
            {t.text}
          </div>
        ))}
      </div>
    </div>
  );
}

function Kpi({ label, value, tone }: { label: string; value?: number; tone?: "critical" }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/50 px-4 py-3">
      <p className="text-xs uppercase tracking-wide text-slate-400">{label}</p>
      <p className={`mt-1 text-2xl font-semibold tabular-nums ${tone === "critical" ? "text-red-300" : ""}`}>
        {value ?? "-"}
      </p>
    </div>
  );
}

const SCORE_PARTS: [string, string][] = [
  ["confidence", "Confidence"],
  ["recency", "Recency"],
  ["corroboration", "Corroboration"],
  ["reputation", "Source reputation"],
  ["type", "Indicator type"],
  ["enrichment", "AbuseIPDB"],
];

function DetailPanel({ alert, onClose }: { alert: Alert; onClose: () => void }) {
  const [data, setData] = useState<{ detail: IndicatorDetail; score: ScoreExplain; notes: Annotations } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const id = alert.indicator_id;
    Promise.all([
      api<IndicatorDetail>(`/indicators/${id}`),
      api<ScoreExplain>(`/indicators/${id}/score`),
      api<Annotations>(`/indicators/${id}/annotations`),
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
  }, [alert.indicator_id]);

  return (
    <aside className="fixed inset-0 z-20 overflow-y-auto bg-slate-950 p-5 lg:static lg:w-[400px] lg:shrink-0 lg:rounded-lg lg:border lg:border-slate-800 lg:bg-slate-900/40">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs uppercase tracking-wide text-slate-400">Alert #{alert.id}</p>
          <SeverityBadge label={alert.severity_label} score={alert.severity_score} />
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
              {pretty(data.detail.type)} / TLP:{data.detail.tlp.toUpperCase()} / {pretty(data.detail.status)} / last seen{" "}
              {timeAgo(data.detail.last_seen)}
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
                const what = [raw.malware, raw.category, raw.threat].find((v) => typeof v === "string" && v) as string | undefined;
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
