"use client";

import { useCallback, useEffect, useState } from "react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { FeatureCollection } from "geojson";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";
import AppShell from "@/components/AppShell";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";

type Band = "critical" | "high" | "medium" | "low";
type Summary = {
  generated_at: string;
  risk: { score: number; parts: { exposure: number; alert_pressure: number; incident_load: number } };
  indicators: { active: number; bands: Record<Band, number> };
  trend: { day: string; indicators: number; alerts: number }[];
  open_alerts: Record<Band, number>;
  incidents: { open: number; by_status: Record<string, number> };
  sightings: { last_7_days: number; hosts: number; top_hosts: { host: string; sightings: number }[]; max_score: number };
  top_malware: { name: string; count: number }[];
  feeds: { name: string; last_polled_at: string | null; last_status: string | null; ok: boolean }[];
  search_available: boolean;
  by_source: { name: string; count: number }[];
  by_category: { name: string; count: number }[];
};
type MapPoint = { lat: number; lon: number; count: number; max_score: number };
type MapData = { points: MapPoint[]; total_ips: number };

const BANDS: Band[] = ["critical", "high", "medium", "low"];
const BAND_COLOR: Record<Band, string> = { critical: "#f87171", high: "#fb923c", medium: "#fbbf24", low: "#64748b" };
const REFRESH_MS = 60_000;

function bandOf(score: number): Band {
  if (score >= 80) return "critical";
  if (score >= 70) return "high";
  if (score >= 60) return "medium";
  return "low";
}

const MAP_W = 960;
const MAP_H = 500;
const topo = world as unknown as Topology<{ countries: GeometryCollection }>;
const countries = feature(topo, topo.objects.countries) as unknown as FeatureCollection;
const projection = geoNaturalEarth1().fitExtent(
  [
    [8, 8],
    [MAP_W - 8, MAP_H - 8],
  ],
  { type: "Sphere" },
);
const pathGen = geoPath(projection);
const SPHERE_PATH = pathGen({ type: "Sphere" }) ?? "";
const COUNTRY_PATHS = countries.features.map((f) => pathGen(f) ?? "");

export default function ExecutivePage() {
  return (
    <AppShell>
      <Executive />
    </AppShell>
  );
}

function Executive() {
  const [summary, setSummary] = useState<Summary | null>(null);
  const [map, setMap] = useState<MapData | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [s, m] = await Promise.all([api<Summary>("/dashboard/summary"), api<MapData>("/dashboard/map")]);
      setSummary(s);
      setMap(m);
      setError(null);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load the overview");
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- async API fetch; state is only set after the request resolves
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  if (!summary) {
    return <div className="grid h-screen place-items-center text-sm text-slate-400">{error ?? "Loading overview..."}</div>;
  }

  const s = summary;
  return (
    <div className="space-y-4 px-6 py-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Executive overview</h1>
          <p className="text-sm text-slate-400">Threat posture across all intelligence sources and internal activity.</p>
        </div>
        <div className="flex items-center gap-3 text-xs text-slate-500">
          <span>Updated {timeAgo(s.generated_at)}, refreshes every minute</span>
          <button onClick={() => void load()} className="rounded bg-slate-800 px-3 py-1.5 text-slate-200 hover:bg-slate-700">
            Refresh
          </button>
        </div>
      </header>

      {error && <p className="rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</p>}

      <div className="grid gap-4 xl:grid-cols-[380px_1fr]">
        <RiskCard risk={s.risk} />
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3">
          <Stat label="Active indicators" value={s.indicators.active} />
          <Stat label="Critical indicators" value={s.indicators.bands.critical} tone="critical" />
          <Stat label="Open critical alerts" value={s.open_alerts.critical} tone="critical" />
          <Stat label="Open alerts (all)" value={BANDS.reduce((n, b) => n + s.open_alerts[b], 0)} />
          <Stat label="Open incidents" value={s.incidents.open} />
          <Stat
            label="Internal sightings, 7 days"
            value={s.sightings.last_7_days}
            note={`${s.sightings.hosts} host${s.sightings.hosts === 1 ? "" : "s"} affected`}
            tone={s.sightings.last_7_days > 0 ? "critical" : undefined}
          />
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="New indicators per day" subtitle="Last 14 days, all feeds">
          <BarChart values={s.trend.map((t) => t.indicators)} labels={s.trend.map((t) => t.day)} color="#38bdf8" />
        </Card>
        <Card title="New alerts per day" subtitle="Last 14 days, all rules">
          <BarChart values={s.trend.map((t) => t.alerts)} labels={s.trend.map((t) => t.day)} color="#f87171" />
        </Card>
      </div>

      <Card title="Severity distribution" subtitle={`${s.indicators.active.toLocaleString()} active indicators`}>
        <BandBar bands={s.indicators.bands} />
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Indicators by source" subtitle="Active indicators per feed (one indicator can come from several feeds)">
          <RankList rows={s.by_source.map((x) => ({ label: x.name, value: x.count }))} color="#38bdf8" />
        </Card>
        <Card title="Indicators by threat category" subtitle="As labelled by the reporting feed">
          <RankList rows={s.by_category.map((x) => ({ label: x.name.replace(/_/g, " "), value: x.count }))} color="#a78bfa" />
        </Card>
      </div>

      {map && (
        <Card
          title="Where threat infrastructure is hosted"
          subtitle={`${map.total_ips.toLocaleString()} geolocated IP indicators. Circle size is the number of IPs, colour is the highest severity.`}
        >
          <ThreatMap points={map.points} />
          <div className="mt-2 flex flex-wrap gap-4 text-xs text-slate-400">
            {BANDS.map((b) => (
              <span key={b} className="flex items-center gap-1.5 capitalize">
                <span className="h-2.5 w-2.5 rounded-full" style={{ background: BAND_COLOR[b] }} />
                {b}
              </span>
            ))}
          </div>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Top malware families" subtitle={s.search_available ? "By indicator count" : "Search index unavailable"}>
          <RankList rows={s.top_malware.map((m) => ({ label: m.name, value: m.count }))} color="#f87171" />
        </Card>
        <Card title="Most-hit internal hosts" subtitle="Sightings of known-bad indicators, 7 days">
          {s.sightings.top_hosts.length > 0 ? (
            <RankList rows={s.sightings.top_hosts.map((h) => ({ label: h.host, value: h.sightings }))} color="#fb923c" />
          ) : (
            <p className="text-sm text-slate-500">No internal sightings this week.</p>
          )}
        </Card>
        <Card title="Feed health" subtitle="Six intelligence sources">
          <ul className="space-y-2">
            {s.feeds.map((f) => (
              <li key={f.name} className="flex items-start justify-between gap-3 text-sm">
                <span className="flex items-center gap-2">
                  <span className={`h-2 w-2 rounded-full ${f.ok ? "bg-emerald-400" : "bg-red-400"}`} />
                  {f.name}
                </span>
                <span className="text-right text-xs text-slate-500">
                  {f.last_polled_at ? timeAgo(f.last_polled_at) : "never"}
                  <br />
                  {f.last_status ?? ""}
                </span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}

function Card({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
      <h2 className="text-sm font-medium">{title}</h2>
      {subtitle && <p className="text-xs text-slate-500">{subtitle}</p>}
      <div className="mt-3">{children}</div>
    </section>
  );
}

function Stat({ label, value, note, tone }: { label: string; value: number; note?: string; tone?: "critical" }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/50 px-4 py-3">
      <p className="text-xs uppercase tracking-wide text-slate-400">{label}</p>
      <p className={`mt-1 text-2xl font-semibold tabular-nums ${tone === "critical" && value > 0 ? "text-red-300" : ""}`}>
        {value.toLocaleString()}
      </p>
      {note && <p className="text-xs text-slate-500">{note}</p>}
    </div>
  );
}

function RiskCard({ risk }: { risk: Summary["risk"] }) {
  const band = bandOf(risk.score);
  const parts: { key: keyof Summary["risk"]["parts"]; label: string; max: number; help: string }[] = [
    { key: "exposure", label: "Exposure", max: 50, help: "worst known-bad indicator seen inside the network this week" },
    { key: "alert_pressure", label: "Alert pressure", max: 30, help: "open critical alerts (10 or more is the maximum)" },
    { key: "incident_load", label: "Incident load", max: 20, help: "open incidents (4 or more is the maximum)" },
  ];
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
      <p className="text-xs uppercase tracking-wide text-slate-400">Headline risk</p>
      <div className="mt-1 flex items-baseline gap-3">
        <span className="text-5xl font-semibold tabular-nums" style={{ color: BAND_COLOR[band] }}>
          {risk.score}
        </span>
        <span className="text-sm capitalize" style={{ color: BAND_COLOR[band] }}>
          {band}
        </span>
        <span className="text-xs text-slate-500">out of 100</span>
      </div>
      <div className="mt-4 space-y-3">
        {parts.map((p) => {
          const value = risk.parts[p.key];
          return (
            <div key={p.key}>
              <div className="flex justify-between text-xs text-slate-300">
                <span>{p.label}</span>
                <span className="tabular-nums text-slate-400">
                  {value} / {p.max}
                </span>
              </div>
              <div className="mt-1 h-1.5 rounded bg-slate-800">
                <div className="h-1.5 rounded" style={{ width: `${(value / p.max) * 100}%`, background: BAND_COLOR[band] }} />
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500">{p.help}</p>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function BarChart({ values, labels, color }: { values: number[]; labels: string[]; color: string }) {
  const W = 480;
  const H = 140;
  const gap = 4;
  const max = Math.max(1, ...values);
  const barW = (W - gap * (values.length - 1)) / values.length;
  const total = values.reduce((a, b) => a + b, 0);
  const peak = values.indexOf(Math.max(...values));
  return (
    <div>
      <p className="mb-2 text-xs text-slate-400">
        {total.toLocaleString()} in total
        {total > 0 && `, peak ${values[peak].toLocaleString()} on ${labels[peak]}`}
      </p>
      <svg viewBox={`0 0 ${W} ${H + 18}`} className="w-full" role="img" aria-label="Daily counts for the last 14 days">
        <line x1={0} x2={W} y1={H} y2={H} stroke="#334155" />
        {values.map((v, i) => {
          const h = v > 0 ? Math.max(2, (v / max) * H) : 0;
          const x = i * (barW + gap);
          return (
            <g key={labels[i]}>
              <rect x={x} y={H - h} width={barW} height={h} rx={2} fill={color} fillOpacity={0.85}>
                <title>{`${labels[i]}: ${v.toLocaleString()}`}</title>
              </rect>
              {i % 2 === 1 && (
                <text x={x + barW / 2} y={H + 13} textAnchor="middle" fontSize={9} fill="#64748b">
                  {labels[i].slice(5)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function BandBar({ bands }: { bands: Record<Band, number> }) {
  const total = BANDS.reduce((n, b) => n + bands[b], 0) || 1;
  return (
    <div>
      <div className="flex h-4 overflow-hidden rounded">
        {BANDS.map((b) =>
          bands[b] > 0 ? (
            <div key={b} style={{ width: `${(bands[b] / total) * 100}%`, background: BAND_COLOR[b] }} title={`${b}: ${bands[b]}`} />
          ) : null,
        )}
      </div>
      <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {BANDS.map((b) => (
          <div key={b} className="text-sm">
            <span className="flex items-center gap-1.5 text-xs capitalize text-slate-400">
              <span className="h-2.5 w-2.5 rounded-sm" style={{ background: BAND_COLOR[b] }} />
              {b}
            </span>
            <span className="tabular-nums">{bands[b].toLocaleString()}</span>
            <span className="text-xs text-slate-500"> ({bands[b] > 0 && bands[b] / total < 0.01 ? "<1" : Math.round((bands[b] / total) * 100)}%)</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function RankList({ rows, color }: { rows: { label: string; value: number }[]; color: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="space-y-2">
      {rows.map((r) => (
        <li key={r.label}>
          <div className="flex justify-between text-sm">
            <span className="truncate">{r.label}</span>
            <span className="tabular-nums text-slate-400">{r.value.toLocaleString()}</span>
          </div>
          <div className="mt-1 h-1.5 rounded bg-slate-800">
            <div className="h-1.5 rounded" style={{ width: `${(r.value / max) * 100}%`, background: color }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

function ThreatMap({ points }: { points: MapPoint[] }) {
  const placed = points
    .flatMap((p) => {
      const xy = projection([p.lon, p.lat]);
      return xy ? [{ ...p, x: xy[0], y: xy[1] }] : [];
    })
    .sort((a, b) => b.count - a.count);
  return (
    <svg viewBox={`0 0 ${MAP_W} ${MAP_H}`} className="w-full" role="img" aria-label="World map of threat IP locations">
      <path d={SPHERE_PATH} fill="#0b1220" stroke="#1e293b" />
      {COUNTRY_PATHS.map((d, i) => (
        <path key={i} d={d} fill="#1e293b" stroke="#0f172a" strokeWidth={0.5} />
      ))}
      {placed.map((p) => {
        const band = bandOf(p.max_score);
        return (
          <circle
            key={`${p.lat},${p.lon}`}
            cx={p.x}
            cy={p.y}
            r={Math.min(16, 2.5 + Math.sqrt(p.count) * 1.6)}
            fill={BAND_COLOR[band]}
            fillOpacity={0.5}
            stroke={BAND_COLOR[band]}
            strokeWidth={0.8}
          >
            <title>{`${p.count} IP${p.count === 1 ? "" : "s"} near ${p.lat}, ${p.lon} (highest score ${p.max_score}, ${band})`}</title>
          </circle>
        );
      })}
    </svg>
  );
}
