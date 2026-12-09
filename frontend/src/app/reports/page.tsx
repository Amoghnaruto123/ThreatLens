"use client";

import { useCallback, useEffect, useState } from "react";
import AppShell, { useMe } from "@/components/AppShell";
import { api, downloadFile } from "@/lib/api";
import { timeAgo } from "@/lib/format";

type ReportRow = { id: number; title: string; created_by: string; created_at: string; size_bytes: number; sha256: string };
type Message = { text: string; tone: "ok" | "error" };

const EXPORTS = [
  { key: "stix80", label: "STIX 2.1 bundle, score 80+", path: "/export/stix?min_severity=80", file: "threatlens.stix.json" },
  { key: "csv70", label: "CSV, score 70+", path: "/export/csv?min_severity=70", file: "threatlens.csv" },
  { key: "kev", label: "CSV, exploited CVEs (CISA KEV)", path: "/export/csv?type=cve&min_severity=0&limit=5000", file: "threatlens-kev.csv" },
];

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : "Something went wrong";
}

export default function ReportsPage() {
  return (
    <AppShell>
      <Reports />
    </AppShell>
  );
}

function Reports() {
  const me = useMe();
  const canExport = me.permissions.includes("hunts.export");
  const [reports, setReports] = useState<ReportRow[] | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<Message | null>(null);

  const load = useCallback(async () => {
    try {
      setReports(await api<ReportRow[]>("/reports"));
    } catch (e: unknown) {
      setMessage({ text: errorText(e), tone: "error" });
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- async API fetch; state is only set after the request resolves
    void load();
  }, [load]);

  const run = async (key: string, work: () => Promise<void>, ok: string) => {
    setBusy(key);
    setMessage(null);
    try {
      await work();
      setMessage({ text: ok, tone: "ok" });
    } catch (e: unknown) {
      setMessage({ text: errorText(e), tone: "error" });
    } finally {
      setBusy(null);
    }
  };

  const generate = () =>
    run(
      "generate",
      async () => {
        const report = await api<ReportRow>("/reports", { method: "POST" });
        await load();
        await downloadFile(`/reports/${report.id}/download`, `report-${report.id}.pdf`);
      },
      "Report generated and downloaded",
    );

  return (
    <div className="space-y-4 px-6 py-5">
      <header>
        <h1 className="text-lg font-semibold tracking-tight">Reports and exports</h1>
        <p className="text-sm text-slate-400">PDF threat reports for stakeholders, and machine-readable exports for other tools.</p>
      </header>

      {message && (
        <p
          className={`rounded-md border px-3 py-2 text-sm ${
            message.tone === "ok" ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200" : "border-red-500/40 bg-red-500/10 text-red-200"
          }`}
        >
          {message.text}
        </p>
      )}

      <div className={`grid gap-4 ${canExport ? "lg:grid-cols-2" : ""}`}>
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
          <h2 className="text-sm font-medium">Threat intelligence report</h2>
          <p className="mt-1 text-xs text-slate-500">
            Executive summary, key findings, internal exposure, incidents, critical indicators and feed health. Marked TLP:AMBER. TLP:RED
            intelligence is never included.
          </p>
          <button
            onClick={() => void generate()}
            disabled={busy !== null}
            className="mt-3 rounded bg-sky-600 px-3 py-1.5 text-sm text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {busy === "generate" ? "Generating..." : "Generate PDF report"}
          </button>
        </section>

        {canExport && (
          <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
            <h2 className="text-sm font-medium">Exports</h2>
            <p className="mt-1 text-xs text-slate-500">Active indicators for SIEM, firewall or TIP import. Every export is audit-logged.</p>
            <div className="mt-3 flex flex-wrap gap-2">
              {EXPORTS.map((x) => (
                <button
                  key={x.key}
                  onClick={() => void run(x.key, () => downloadFile(x.path, x.file), `Downloaded: ${x.label}`)}
                  disabled={busy !== null}
                  className="rounded bg-slate-800 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                >
                  {busy === x.key ? "Preparing..." : x.label}
                </button>
              ))}
            </div>
          </section>
        )}
      </div>

      <section className="rounded-lg border border-slate-800">
        <h2 className="border-b border-slate-800 px-4 py-2.5 text-sm font-medium">Generated reports</h2>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-sm">
            <thead className="bg-slate-900 text-xs uppercase tracking-wide text-slate-400">
              <tr>
                <th className="px-4 py-2.5 font-medium">Report</th>
                <th className="px-4 py-2.5 font-medium">Created</th>
                <th className="px-4 py-2.5 font-medium">Size</th>
                <th className="px-4 py-2.5 font-medium">SHA-256</th>
                <th className="w-px px-4 py-2.5" />
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {reports?.map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-2.5">
                    <p className="text-slate-200">{r.title}</p>
                    <p className="text-xs text-slate-500">#{r.id}</p>
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">
                    {r.created_by}, {timeAgo(r.created_at)}
                  </td>
                  <td className="px-4 py-2.5 tabular-nums text-slate-400">{Math.round(r.size_bytes / 1024)} KB</td>
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-500" title={r.sha256}>
                    {r.sha256.slice(0, 12)}...
                  </td>
                  <td className="px-4 py-2.5">
                    <button
                      onClick={() => void run(`dl${r.id}`, () => downloadFile(`/reports/${r.id}/download`, `report-${r.id}.pdf`), "Report downloaded")}
                      disabled={busy !== null}
                      className="rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                    >
                      Download
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {reports && reports.length === 0 && <p className="px-4 py-8 text-center text-sm text-slate-500">No reports yet.</p>}
        </div>
      </section>
    </div>
  );
}
