"use client";

import { useEffect, useRef, useState } from "react";
import AppShell, { useMe } from "@/components/AppShell";
import IndicatorPanel from "@/components/IndicatorPanel";
import SeverityBadge from "@/components/SeverityBadge";
import { api } from "@/lib/api";
import { pretty, timeAgo } from "@/lib/format";

type Hit = {
  id: string;
  value: string;
  type: string;
  severity_score: number;
  severity_label: string;
  confidence: number;
  tlp: string;
  status: string;
  first_seen: string;
  last_seen: string;
  sources: string[];
  malware: string[];
  country: string | null;
  asn: string | null;
  hosting: boolean | null;
  abuse_confidence: number | null;
  tags?: string[];
  techniques?: string[];
};
type Facet = { key: string; count: number };
type SearchResult = { total: number; limit: number; offset: number; items: Hit[]; facets: Record<string, Facet[]> };

const FILTER_KEYS = ["band", "type", "source", "malware", "country", "technique", "tag", "status"] as const;
type FilterKey = (typeof FILTER_KEYS)[number];
type Query = { q: string; filters: Partial<Record<FilterKey, string>>; sort: string; minSeverity: number; offset: number };

const FACET_TITLES: Record<FilterKey, string> = {
  band: "Severity",
  type: "Type",
  source: "Source",
  malware: "Malware family",
  country: "Country (geolocated IPs)",
  technique: "ATT&CK technique",
  tag: "Tag",
  status: "Status",
};
const SORTS = [
  { value: "severity_score", label: "Highest severity" },
  { value: "confidence", label: "Highest confidence" },
  { value: "last_seen", label: "Most recently seen" },
  { value: "first_seen", label: "Most recently first seen" },
];
const MIN_SEVERITY = [0, 40, 60, 70, 80];
const PAGE = 25;
const MAX_WINDOW = 10000;
const EMPTY: Query = { q: "", filters: {}, sort: "severity_score", minSeverity: 0, offset: 0 };

function toParams(q: Query): string {
  const p = new URLSearchParams();
  if (q.q) p.set("q", q.q);
  for (const k of FILTER_KEYS) {
    const v = q.filters[k];
    if (v) p.set(k, v);
  }
  if (q.minSeverity > 0) p.set("min_severity", String(q.minSeverity));
  if (q.sort !== "severity_score") p.set("sort", q.sort);
  if (q.offset > 0) p.set("offset", String(q.offset));
  p.set("limit", String(PAGE));
  return p.toString();
}

function readUrl(): Query {
  const p = new URLSearchParams(window.location.search);
  const filters: Partial<Record<FilterKey, string>> = {};
  for (const k of FILTER_KEYS) {
    const v = p.get(k);
    if (v) filters[k] = v;
  }
  const sort = p.get("sort") ?? "";
  const min = Number(p.get("min_severity") ?? 0);
  const offset = Number(p.get("offset") ?? 0);
  return {
    q: p.get("q") ?? "",
    filters,
    sort: SORTS.some((s) => s.value === sort) ? sort : "severity_score",
    minSeverity: Number.isFinite(min) ? Math.min(100, Math.max(0, Math.floor(min))) : 0,
    offset: Number.isFinite(offset) && offset > 0 ? Math.floor(offset) : 0,
  };
}

function csvCell(value: unknown): string {
  let s = Array.isArray(value) ? value.join("; ") : value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function downloadCsv(items: Hit[]): void {
  const cols: (keyof Hit)[] = [
    "value", "type", "severity_score", "severity_label", "confidence", "status", "sources", "malware",
    "country", "asn", "abuse_confidence", "tags", "techniques", "first_seen", "last_seen",
  ];
  const lines = [cols.join(","), ...items.map((h) => cols.map((c) => csvCell(h[c])).join(","))];
  const url = URL.createObjectURL(new Blob([lines.join("\r\n")], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "threatlens-hunt.csv";
  a.click();
  URL.revokeObjectURL(url);
}

export default function HuntPage() {
  return (
    <AppShell>
      <HuntGate />
    </AppShell>
  );
}

function HuntGate() {
  const me = useMe();
  if (!me.permissions.includes("intel.search")) {
    return (
      <div className="p-8">
        <h1 className="text-lg font-semibold">Threat hunting</h1>
        <p className="mt-2 text-sm text-slate-400">Your role ({pretty(me.role)}) does not include intelligence search.</p>
      </div>
    );
  }
  return <Hunt />;
}

function Hunt() {
  // Hunting renders only in the browser (AppShell shows it after sign-in), so the URL can seed state directly.
  const ready = true;
  const [query, setQuery] = useState<Query>(readUrl);
  const [text, setText] = useState(() => readUrl().q);
  const [result, setResult] = useState<SearchResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const seq = useRef(0);


  useEffect(() => {
    if (!ready) return;
    const t = setTimeout(() => {
      const q = text.trim();
      setQuery((cur) => (cur.q === q ? cur : { ...cur, q, offset: 0 }));
    }, 300);
    return () => clearTimeout(t);
  }, [text, ready]);

  useEffect(() => {
    if (!ready) return;
    const params = toParams(query);
    window.history.replaceState(null, "", `?${params}`);
    const id = ++seq.current;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- marks the new search as in flight before the request starts
    setLoading(true);
    api<SearchResult>(`/search?${params}`)
      .then((r) => {
        if (id === seq.current) {
          setResult(r);
          setError(null);
        }
      })
      .catch((e: unknown) => {
        if (id === seq.current) setError(e instanceof Error ? e.message : "Search failed");
      })
      .finally(() => {
        if (id === seq.current) setLoading(false);
      });
  }, [query, ready]);

  const setFilter = (key: FilterKey, value: string | null) => {
    setQuery((cur) => {
      const filters = { ...cur.filters };
      if (value === null || filters[key] === value) delete filters[key];
      else filters[key] = value;
      return { ...cur, filters, offset: 0 };
    });
  };

  const clearAll = () => {
    setText("");
    setQuery(EMPTY);
  };

  const flash = (message: string) => {
    setNotice(message);
    setTimeout(() => setNotice(null), 2500);
  };

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      flash("Hunt link copied");
    } catch {
      flash("Copy failed: use the address bar");
    }
  };

  const active = FILTER_KEYS.filter((k) => query.filters[k]);
  const total = result?.total ?? 0;
  const reachable = Math.min(total, MAX_WINDOW);
  const from = total === 0 ? 0 : query.offset + 1;
  const to = Math.min(query.offset + PAGE, total);

  return (
    <div className="flex h-screen flex-col">
      <header className="space-y-3 border-b border-slate-800 px-6 py-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight">Threat hunting</h1>
            <p className="text-sm text-slate-400">Search, filter and pivot across every indicator.</p>
          </div>
          <div className="flex gap-2">
            <button onClick={() => void copyLink()} className="rounded bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700">
              Copy link
            </button>
            <button
              onClick={() => result && downloadCsv(result.items)}
              disabled={!result || result.items.length === 0}
              className="rounded bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              Export page as CSV
            </button>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Search value or malware family, e.g. bandar, 185.220, QakBot"
            maxLength={200}
            className="min-w-[240px] flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm outline-none focus:border-sky-500"
          />
          <select
            value={query.sort}
            onChange={(e) => setQuery((cur) => ({ ...cur, sort: e.target.value, offset: 0 }))}
            className="rounded-md border border-slate-700 bg-slate-950 px-2 py-2 text-sm"
          >
            {SORTS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
          <select
            value={query.minSeverity}
            onChange={(e) => setQuery((cur) => ({ ...cur, minSeverity: Number(e.target.value), offset: 0 }))}
            className="rounded-md border border-slate-700 bg-slate-950 px-2 py-2 text-sm"
          >
            {MIN_SEVERITY.map((m) => (
              <option key={m} value={m}>
                {m === 0 ? "Any score" : `Score ${m}+`}
              </option>
            ))}
          </select>
        </div>
        {(active.length > 0 || query.q) && (
          <div className="flex flex-wrap items-center gap-2">
            {active.map((k) => (
              <button
                key={k}
                onClick={() => setFilter(k, null)}
                className="rounded-full bg-sky-500/15 px-3 py-1 text-xs text-sky-200 ring-1 ring-inset ring-sky-500/30 hover:bg-sky-500/25"
              >
                {FACET_TITLES[k].split(" (")[0]}: {pretty(query.filters[k] ?? "")} x
              </button>
            ))}
            <button onClick={clearAll} className="text-xs text-slate-400 hover:text-slate-200">
              Clear all
            </button>
          </div>
        )}
      </header>

      {error && <p className="mx-6 mt-3 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</p>}

      <div className="grid min-h-0 flex-1 gap-4 px-6 py-4 lg:grid-cols-[240px_1fr]">
        <nav className="min-h-0 space-y-5 overflow-y-auto pr-1">
          {FILTER_KEYS.map((k) => {
            const buckets = result?.facets[k] ?? [];
            if (buckets.length === 0) return null;
            return (
              <div key={k}>
                <h3 className="text-xs font-medium uppercase tracking-wide text-slate-400">{FACET_TITLES[k]}</h3>
                <ul className="mt-1.5 space-y-0.5">
                  {buckets.map((b) => {
                    const on = query.filters[k] === b.key;
                    return (
                      <li key={b.key}>
                        <button
                          onClick={() => setFilter(k, b.key)}
                          className={`flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left text-sm ${
                            on ? "bg-sky-500/15 text-sky-200" : "text-slate-300 hover:bg-slate-900"
                          }`}
                        >
                          <span className="truncate capitalize">{pretty(b.key)}</span>
                          <span className="tabular-nums text-xs text-slate-500">{b.count.toLocaleString()}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </nav>

        <div className="flex min-h-0 min-w-0 gap-4">
          <div className="flex min-w-0 flex-1 flex-col rounded-lg border border-slate-800">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2 text-xs text-slate-400">
              <span>
                {loading ? "Searching..." : `${from.toLocaleString()}-${to.toLocaleString()} of ${total.toLocaleString()} indicators`}
              </span>
              <span className="flex gap-2">
                <button
                  disabled={query.offset === 0}
                  onClick={() => setQuery((cur) => ({ ...cur, offset: Math.max(0, cur.offset - PAGE) }))}
                  className="rounded bg-slate-800 px-2 py-1 disabled:opacity-40"
                >
                  Prev
                </button>
                <button
                  disabled={query.offset + PAGE >= reachable}
                  onClick={() => setQuery((cur) => ({ ...cur, offset: cur.offset + PAGE }))}
                  className="rounded bg-slate-800 px-2 py-1 disabled:opacity-40"
                >
                  Next
                </button>
              </span>
            </div>
            <div className="min-h-0 flex-1 overflow-auto">
              <table className="w-full min-w-[540px] text-left text-sm">
                <thead className="sticky top-0 bg-slate-900 text-xs uppercase tracking-wide text-slate-400">
                  <tr>
                    <th className="w-36 px-4 py-2.5 font-medium">Severity</th>
                    <th className="px-4 py-2.5 font-medium">Indicator</th>
                    <th className="w-48 px-4 py-2.5 font-medium">Context</th>
                    <th className="w-28 px-4 py-2.5 font-medium">Last seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {result?.items.map((h) => (
                    <tr
                      key={h.id}
                      onClick={() => setSelected(h.id)}
                      className={`cursor-pointer hover:bg-slate-900/70 ${selected === h.id ? "bg-slate-900" : ""}`}
                    >
                      <td className="px-4 py-2.5">
                        <SeverityBadge label={h.severity_label} score={h.severity_score} />
                      </td>
                      <td className="max-w-0 px-4 py-2.5">
                        <p className="truncate font-mono text-[13px] text-slate-200" title={h.value}>
                          {h.value}
                        </p>
                        <p className="truncate text-xs text-slate-500">
                          {pretty(h.type)} / {h.sources.join(", ") || "no source"}
                        </p>
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap gap-1" onClick={(e) => e.stopPropagation()}>
                          {h.malware.slice(0, 2).map((m) => (
                            <button
                              key={m}
                              onClick={() => setFilter("malware", m)}
                              className="rounded bg-red-500/10 px-1.5 py-0.5 text-xs text-red-200 hover:bg-red-500/20"
                            >
                              {m}
                            </button>
                          ))}
                          {h.country && (
                            <button
                              onClick={() => setFilter("country", h.country as string)}
                              className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-200 hover:bg-slate-700"
                            >
                              {h.country}
                            </button>
                          )}
                          {h.abuse_confidence !== null && (
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">
                              abuse {h.abuse_confidence}%
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-xs text-slate-400">{timeAgo(h.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {result && result.items.length === 0 && (
                <p className="px-4 py-10 text-center text-sm text-slate-500">No indicators match this hunt.</p>
              )}
              {total > MAX_WINDOW && query.offset + PAGE >= MAX_WINDOW && (
                <p className="px-4 py-3 text-xs text-slate-500">Only the first 10,000 results can be paged. Narrow the hunt to see more.</p>
              )}
            </div>
          </div>
          {selected && <IndicatorPanel key={selected} indicatorId={selected} onClose={() => setSelected(null)} />}
        </div>
      </div>

      {notice && (
        <div className="fixed bottom-4 right-4 z-30 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 shadow-lg">
          {notice}
        </div>
      )}
    </div>
  );
}
