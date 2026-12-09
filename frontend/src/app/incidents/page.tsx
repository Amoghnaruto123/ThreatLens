"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import AppShell, { useMe } from "@/components/AppShell";
import SeverityBadge from "@/components/SeverityBadge";
import { api } from "@/lib/api";
import { pretty, timeAgo } from "@/lib/format";
import { useRealtime } from "@/lib/useRealtime";

type IncidentSummary = {
  id: number;
  title: string;
  status: string;
  severity_label: string;
  owner: string | null;
  created_at: string;
  updated_at: string;
};
type IncidentList = { total: number; items: IncidentSummary[] };
type IncidentDetail = IncidentSummary & {
  created_by: string;
  alerts: { id: number; title: string; status: string; severity_score: number }[];
  indicators: { id: string; value: string; type: string; severity_score: number }[];
};
type TimelineEntry = {
  timestamp: string;
  actor: string;
  kind: string;
  message: string;
  details: Record<string, unknown> | null;
};

const FILTERS = ["", "open", "investigating", "contained", "closed"];
const NEXT: Record<string, string[]> = {
  open: ["investigating", "contained", "closed"],
  investigating: ["contained", "closed"],
  contained: ["investigating", "closed"],
  closed: [],
};
const STATUS_STYLE: Record<string, string> = {
  open: "bg-sky-500/15 text-sky-200 ring-sky-500/30",
  investigating: "bg-amber-400/15 text-amber-200 ring-amber-400/30",
  contained: "bg-violet-500/15 text-violet-200 ring-violet-500/30",
  closed: "bg-slate-700/40 text-slate-300 ring-slate-600/40",
};
const KIND_DOT: Record<string, string> = {
  event_correlated: "bg-red-400",
  created: "bg-sky-400",
  alert_linked: "bg-orange-400",
  indicator_linked: "bg-orange-400",
  status_change: "bg-amber-300",
  owner_change: "bg-slate-400",
  note: "bg-slate-200",
};

function StatusPill({ status }: { status: string }) {
  return (
    <span className={`rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${STATUS_STYLE[status] ?? STATUS_STYLE.closed}`}>
      {pretty(status)}
    </span>
  );
}

export default function IncidentsPage() {
  return (
    <AppShell>
      <IncidentsGate />
    </AppShell>
  );
}

function IncidentsGate() {
  const me = useMe();
  if (!me.permissions.includes("incidents.manage")) {
    return (
      <div className="p-8">
        <h1 className="text-lg font-semibold">Incidents</h1>
        <p className="mt-2 text-sm text-slate-400">Your role ({pretty(me.role)}) does not include incident management.</p>
      </div>
    );
  }
  return <Incidents />;
}

function Incidents() {
  const [filter, setFilter] = useState("");
  const [list, setList] = useState<IncidentList | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    try {
      const query = filter ? `?status=${filter}&limit=100` : "?limit=100";
      const result = await api<IncidentList>(`/incidents${query}`);
      setList(result);
      setSelectedId((current) => current ?? result.items[0]?.id ?? null);
      setError(null);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load incidents");
    }
  }, [filter]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- async API fetch; state is only set after the request resolves
    void loadList();
  }, [loadList]);

  return (
    <div className="flex h-screen flex-col">
      <header className="border-b border-slate-800 px-6 py-4">
        <h1 className="text-lg font-semibold tracking-tight">Incidents</h1>
        <p className="text-sm text-slate-400">Investigations, their linked intelligence and an append-only timeline.</p>
      </header>

      <div className="flex gap-1 overflow-x-auto px-6 pt-4">
        {FILTERS.map((f) => (
          <button
            key={f || "all"}
            onClick={() => setFilter(f)}
            className={`whitespace-nowrap rounded-md px-3 py-1.5 text-sm capitalize ${
              filter === f ? "bg-slate-800 text-slate-100" : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
            }`}
          >
            {f ? pretty(f) : "All"}
          </button>
        ))}
      </div>

      {error && <p className="mx-6 mt-3 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</p>}

      <div className="grid min-h-0 flex-1 gap-4 px-6 py-4 lg:grid-cols-[340px_1fr]">
        <ul className="min-h-0 space-y-2 overflow-y-auto">
          {list?.items.map((inc) => (
            <li key={inc.id}>
              <button
                onClick={() => setSelectedId(inc.id)}
                className={`w-full rounded-lg border px-4 py-3 text-left ${
                  selectedId === inc.id ? "border-sky-600/60 bg-slate-900" : "border-slate-800 bg-slate-900/40 hover:bg-slate-900"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs text-slate-500">#{inc.id}</span>
                  <StatusPill status={inc.status} />
                </div>
                <p className="mt-1 line-clamp-2 text-sm text-slate-200">{inc.title}</p>
                <div className="mt-2 flex items-center justify-between">
                  <SeverityBadge label={inc.severity_label} />
                  <span className="text-xs text-slate-500">
                    {inc.owner ?? "unowned"} / {timeAgo(inc.updated_at)}
                  </span>
                </div>
              </button>
            </li>
          ))}
          {list && list.items.length === 0 && (
            <li className="rounded-lg border border-dashed border-slate-800 px-4 py-8 text-center text-sm text-slate-500">
              No incidents. Escalate an alert from the alert queue to open one.
            </li>
          )}
        </ul>

        {selectedId !== null ? (
          <IncidentView key={selectedId} id={selectedId} onChanged={loadList} />
        ) : (
          <div className="grid place-items-center rounded-lg border border-slate-800 text-sm text-slate-500">Select an incident</div>
        )}
      </div>
    </div>
  );
}

function IncidentView({ id, onChanged }: { id: number; onChanged: () => Promise<void> }) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [timeline, setTimeline] = useState<TimelineEntry[]>([]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [flash, setFlash] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [d, t] = await Promise.all([
        api<IncidentDetail>(`/incidents/${id}`),
        api<TimelineEntry[]>(`/incidents/${id}/timeline`),
      ]);
      setDetail(d);
      setTimeline(t);
      setError(null);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load incident");
    }
  }, [id]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- async API fetch; state is only set after the request resolves
    void load();
  }, [load]);

  const onLive = useCallback(() => {
    setFlash(true);
    setTimeout(() => setFlash(false), 1500);
    void load();
    void onChanged();
  }, [load, onChanged]);
  const live = useRealtime([`incidents.${id}`], onLive);

  const update = async (body: Record<string, unknown>): Promise<boolean> => {
    setBusy(true);
    try {
      await api(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body) });
      await load();
      await onChanged();
      return true;
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Update failed");
      return false;
    } finally {
      setBusy(false);
    }
  };

  const submitNote = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const text = note.trim();
    if (!text) return;
    if (await update({ note: text })) setNote("");
  };

  if (!detail) {
    return (
      <div className="grid place-items-center rounded-lg border border-slate-800 text-sm text-slate-400">
        {error ?? "Loading incident..."}
      </div>
    );
  }

  return (
    <section
      className={`min-h-0 overflow-y-auto rounded-lg border bg-slate-900/40 p-5 transition-colors ${
        flash ? "border-sky-500" : "border-slate-800"
      }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs text-slate-500">
            Incident #{detail.id} / opened by {detail.created_by} {timeAgo(detail.created_at)}
          </p>
          <h2 className="mt-1 break-words text-base font-semibold">{detail.title}</h2>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <StatusPill status={detail.status} />
            <SeverityBadge label={detail.severity_label} />
            <span className="text-xs text-slate-400">Owner: {detail.owner ?? "unowned"}</span>
          </div>
        </div>
        <span className={`flex items-center gap-2 text-xs ${live ? "text-emerald-300" : "text-slate-500"}`}>
          <span className={`h-2 w-2 rounded-full ${live ? "bg-emerald-400" : "bg-slate-600"}`} />
          {live ? "Live" : "Reconnecting"}
        </span>
      </div>

      {NEXT[detail.status].length > 0 && (
        <div className="mt-4 flex flex-wrap gap-2">
          {NEXT[detail.status].map((s) => (
            <button
              key={s}
              disabled={busy}
              onClick={() => void update({ status: s })}
              className={`rounded px-3 py-1.5 text-xs capitalize disabled:opacity-50 ${
                s === "closed" ? "bg-slate-800 text-slate-300 hover:bg-slate-700" : "bg-sky-600 text-white hover:bg-sky-500"
              }`}
            >
              Move to {pretty(s)}
            </button>
          ))}
        </div>
      )}

      {error && <p className="mt-3 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</p>}

      <div className="mt-6 grid gap-6 xl:grid-cols-[1fr_320px]">
        <div>
          <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Timeline</h3>
          <ol className="mt-3 border-l border-slate-800">
            {timeline.map((t, i) => (
              <li key={i} className="relative pb-4 pl-5">
                <span className={`absolute -left-[5px] top-1.5 h-2.5 w-2.5 rounded-full ${KIND_DOT[t.kind] ?? "bg-slate-500"}`} />
                <p className="text-xs text-slate-500">
                  {new Date(t.timestamp).toLocaleString()} / <span className="capitalize">{pretty(t.kind)}</span> / {t.actor}
                </p>
                <p className="mt-0.5 break-words text-sm text-slate-200">{t.message}</p>
              </li>
            ))}
          </ol>

          {detail.status !== "closed" && (
            <form onSubmit={submitNote} className="mt-2">
              <textarea
                value={note}
                onChange={(e) => setNote(e.target.value)}
                maxLength={2000}
                rows={3}
                placeholder="Add a note to the timeline"
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-sky-500"
              />
              <button
                type="submit"
                disabled={busy || !note.trim()}
                className="mt-2 rounded bg-sky-600 px-3 py-1.5 text-xs text-white hover:bg-sky-500 disabled:opacity-50"
              >
                Add note
              </button>
            </form>
          )}
        </div>

        <div className="space-y-6">
          <div>
            <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Linked alerts</h3>
            <ul className="mt-2 space-y-2">
              {detail.alerts.map((a) => (
                <li key={a.id} className="rounded-md bg-slate-900 px-3 py-2">
                  <p className="break-words font-mono text-xs text-slate-200">{a.title}</p>
                  <p className="mt-1 text-xs capitalize text-slate-500">
                    #{a.id} / score {a.severity_score} / {pretty(a.status)}
                  </p>
                </li>
              ))}
              {detail.alerts.length === 0 && <li className="text-xs text-slate-500">None</li>}
            </ul>
          </div>
          <div>
            <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">Linked indicators</h3>
            <ul className="mt-2 space-y-2">
              {detail.indicators.map((ind) => (
                <li key={ind.id} className="rounded-md bg-slate-900 px-3 py-2">
                  <p className="break-all font-mono text-xs text-slate-200">{ind.value}</p>
                  <p className="mt-1 text-xs text-slate-500">
                    {pretty(ind.type)} / score {ind.severity_score}
                  </p>
                </li>
              ))}
              {detail.indicators.length === 0 && <li className="text-xs text-slate-500">None</li>}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
