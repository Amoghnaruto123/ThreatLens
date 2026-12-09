"use client";

import { useEffect, useRef, useState } from "react";
import AppShell, { useMe } from "@/components/AppShell";
import SeverityBadge from "@/components/SeverityBadge";
import { api } from "@/lib/api";
import { pretty, timeAgo } from "@/lib/format";

type EventHit = {
  id: string;
  occurred_at: string;
  source: string;
  host: string | null;
  observable: string;
  observable_type: string;
  action: string | null;
  matched: boolean;
  severity_score: number | null;
  severity_label: string | null;
};
type Facet = { key: string; count: number };
type Result = { total: number; items: EventHit[]; facets: Record<string, Facet[]> };

const FILTERS = ["matched", "source", "action", "observable_type", "host"] as const;
type FilterKey = (typeof FILTERS)[number];
const TITLES: Record<FilterKey, string> = {
  matched: "Known-bad match",
  source: "Sensor",
  action: "Action",
  observable_type: "Observable type",
  host: "Host",
};
const PAGE = 25;

function facetLabel(key: FilterKey, value: string): string {
  if (key === "matched") return value === "true" ? "Matched a known indicator" : "No match";
  return pretty(value);
}

export default function EventsPage() {
  return (
    <AppShell>
      <EventsGate />
    </AppShell>
  );
}

function EventsGate() {
  const me = useMe();
  if (!me.permissions.includes("intel.search")) {
    return (
      <div className="p-8">
        <h1 className="text-lg font-semibold">Event search</h1>
        <p className="mt-2 text-sm text-slate-400">Your role ({pretty(me.role)}) does not include intelligence search.</p>
      </div>
    );
  }
  return <EventSearch />;
}

function EventSearch() {
  const [text, setText] = useState("");
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<Partial<Record<FilterKey, string>>>({});
  const [offset, setOffset] = useState(0);
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState<string | null>(null);
  const seq = useRef(0);

  useEffect(() => {
    const t = setTimeout(() => {
      setQ(text.trim());
      setOffset(0);
    }, 300);
    return () => clearTimeout(t);
  }, [text]);

  useEffect(() => {
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    for (const k of FILTERS) {
      const v = filters[k];
      if (v) params.set(k, v);
    }
    params.set("limit", String(PAGE));
    if (offset) params.set("offset", String(offset));
    const id = ++seq.current;
    api<Result>(`/search/events?${params}`)
      .then((r) => {
        if (id === seq.current) {
          setResult(r);
          setError(null);
        }
      })
      .catch((e: unknown) => {
        if (id === seq.current) setError(e instanceof Error ? e.message : "Search failed");
      });
  }, [q, filters, offset]);

  const toggle = (key: FilterKey, value: string) => {
    setFilters((cur) => {
      const next = { ...cur };
      if (next[key] === value) delete next[key];
      else next[key] = value;
      return next;
    });
    setOffset(0);
  };

  const total = result?.total ?? 0;
  const active = FILTERS.filter((k) => filters[k]);

  return (
    <div className="flex h-screen flex-col">
      <header className="space-y-3 border-b border-slate-800 px-6 py-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Event search</h1>
          <p className="text-sm text-slate-400">Internal security events from firewall, DNS, proxy and EDR sensors.</p>
        </div>
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Search an observable or host, e.g. WS-014, 50.16, bandarbos"
          maxLength={200}
          className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm outline-none focus:border-sky-500"
        />
        {active.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {active.map((k) => (
              <button
                key={k}
                onClick={() => toggle(k, filters[k] as string)}
                className="rounded-full bg-sky-500/15 px-3 py-1 text-xs text-sky-200 ring-1 ring-inset ring-sky-500/30"
              >
                {TITLES[k]}: {facetLabel(k, filters[k] as string)} x
              </button>
            ))}
          </div>
        )}
      </header>

      {error && <p className="mx-6 mt-3 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</p>}

      <div className="grid min-h-0 flex-1 gap-4 px-6 py-4 lg:grid-cols-[240px_1fr]">
        <nav className="min-h-0 space-y-5 overflow-y-auto">
          {FILTERS.map((k) => {
            const buckets = result?.facets[k] ?? [];
            if (buckets.length === 0) return null;
            return (
              <div key={k}>
                <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">{TITLES[k]}</h3>
                <ul className="mt-1.5 space-y-0.5">
                  {buckets.map((b) => (
                    <li key={b.key}>
                      <button
                        onClick={() => toggle(k, b.key)}
                        className={`flex w-full justify-between gap-2 rounded px-2 py-1 text-left text-sm ${
                          filters[k] === b.key ? "bg-sky-500/15 text-sky-200" : "text-slate-300 hover:bg-slate-900"
                        }`}
                      >
                        <span className="truncate">{facetLabel(k, b.key)}</span>
                        <span className="tabular-nums text-xs text-slate-500">{b.count.toLocaleString()}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </nav>

        <div className="flex min-h-0 min-w-0 flex-col rounded-lg border border-slate-800">
          <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2 text-xs text-slate-400">
            <span>
              {total === 0 ? 0 : offset + 1}-{Math.min(offset + PAGE, total)} of {total.toLocaleString()} events
            </span>
            <span className="flex gap-2">
              <button disabled={offset === 0} onClick={() => setOffset((o) => Math.max(0, o - PAGE))} className="rounded bg-slate-800 px-2 py-1 disabled:opacity-40">
                Prev
              </button>
              <button disabled={offset + PAGE >= Math.min(total, 10000)} onClick={() => setOffset((o) => o + PAGE)} className="rounded bg-slate-800 px-2 py-1 disabled:opacity-40">
                Next
              </button>
            </span>
          </div>
          <div className="min-h-0 flex-1 overflow-auto">
            <table className="w-full min-w-[640px] text-left text-sm">
              <thead className="sticky top-0 bg-slate-900 text-xs uppercase tracking-wide text-slate-400">
                <tr>
                  <th className="w-28 px-4 py-2.5 font-medium">When</th>
                  <th className="w-28 px-4 py-2.5 font-medium">Host</th>
                  <th className="w-36 px-4 py-2.5 font-medium">Sensor / action</th>
                  <th className="px-4 py-2.5 font-medium">Observable</th>
                  <th className="w-36 px-4 py-2.5 font-medium">Known-bad match</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {result?.items.map((e) => (
                  <tr key={e.id} className="hover:bg-slate-900/70">
                    <td className="whitespace-nowrap px-4 py-2.5 text-xs text-slate-400" title={new Date(e.occurred_at).toLocaleString()}>
                      {timeAgo(e.occurred_at)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-200">{e.host ?? "-"}</td>
                    <td className="px-4 py-2.5 text-xs text-slate-300">
                      {e.source} / <span className={e.action === "allowed" && e.matched ? "text-red-300" : ""}>{e.action ?? "-"}</span>
                    </td>
                    <td className="max-w-0 px-4 py-2.5">
                      <p className="truncate font-mono text-[13px] text-slate-200" title={e.observable}>
                        {e.observable}
                      </p>
                      <p className="text-xs text-slate-500">{pretty(e.observable_type)}</p>
                    </td>
                    <td className="px-4 py-2.5">
                      {e.matched && e.severity_label ? (
                        <SeverityBadge label={e.severity_label} score={e.severity_score ?? undefined} />
                      ) : (
                        <span className="text-xs text-slate-500">no match</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {result && result.items.length === 0 && <p className="px-4 py-10 text-center text-sm text-slate-500">No events match.</p>}
          </div>
        </div>
      </div>
    </div>
  );
}
