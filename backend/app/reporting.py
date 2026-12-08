from datetime import datetime

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from app.scoring import severity_label

BAND_RGB = {
    "critical": (220, 38, 38),
    "high": (234, 88, 12),
    "medium": (202, 138, 4),
    "low": (100, 116, 139),
}
REPORT_TLP = "AMBER"
NEXT_LINE = {"new_x": XPos.LMARGIN, "new_y": YPos.NEXT}

METHODOLOGY = (
    "Indicator severity (0-100) adds five parts: source confidence (30), recency of the latest sighting "
    "or feed report (20), corroboration by several feeds (15), feed reputation (10) and indicator type (5), "
    "plus AbuseIPDB reputation (20) for checked IP addresses. Indicators without AbuseIPDB data are scored "
    "out of the other 80 points and scaled to 100. Bands: critical 80+, high 70+, medium 60+, low below 60.\n\n"
    "Headline risk adds three parts: exposure (50%, the worst known-bad indicator seen inside the network "
    "in the last 7 days), alert pressure (30%, open critical alerts, 10 or more is the maximum) and incident "
    "load (20%, open incidents, 4 or more is the maximum)."
)


def txt(value) -> str:
    """Core PDF fonts only cover Latin-1, so replace anything outside it."""
    return str(value).encode("latin-1", "replace").decode("latin-1")


def short(value: str, limit: int = 44) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def share(n: int, total: int) -> str:
    pct = n * 100 / total if total else 0
    return "<1%" if 0 < pct < 1 else f"{round(pct)}%"


def key_findings(s: dict) -> list[str]:
    findings = []
    risk = s["risk"]
    parts = risk["parts"]
    top = max(parts, key=parts.get)
    findings.append(
        f"Headline risk is {risk['score']}/100 ({severity_label(risk['score'])}). "
        f"The largest contributor is {top.replace('_', ' ')} ({parts[top]} points)."
    )
    critical = s["open_alerts"]["critical"]
    if critical:
        findings.append(f"{critical:,} critical alerts are open and waiting for triage.")
    seen = s["sightings"]
    if seen["last_7_days"]:
        findings.append(
            f"Known-bad indicators were seen inside the network {seen['last_7_days']} times on "
            f"{seen['hosts']} hosts in the last 7 days (worst score {seen['max_score']})."
        )
    else:
        findings.append("No known-bad indicators were seen inside the network in the last 7 days.")
    if s["top_malware"]:
        family = s["top_malware"][0]
        findings.append(
            f"The most widespread malware family in current intelligence is {family['name']} "
            f"({family['count']:,} indicators)."
        )
    unhealthy = [f["name"] for f in s["feeds"] if not f["ok"]]
    findings.append(
        "All intelligence feeds are healthy." if not unhealthy else f"Feeds needing attention: {', '.join(unhealthy)}."
    )
    return findings


class ReportPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(202, 138, 4)
        self.cell(0, 5, f"TLP:{REPORT_TLP}", align="R", **NEXT_LINE)
        self.set_text_color(0, 0, 0)
        self.ln(2)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 5, f"ThreatLens threat intelligence report  |  TLP:{REPORT_TLP}  |  Page {self.page_no()}/{{nb}}", align="C")


def _heading(pdf: FPDF, text: str) -> None:
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, txt(text), **NEXT_LINE)
    pdf.set_font("Helvetica", "", 10)


def _table(pdf: FPDF, headers, rows, widths, align) -> None:
    pdf.set_font("Helvetica", "", 9)
    with pdf.table(col_widths=widths, text_align=align, line_height=5.5, first_row_as_headings=True) as table:
        head = table.row()
        for h in headers:
            head.cell(txt(h))
        for values in rows:
            row = table.row()
            for v in values:
                row.cell(txt(v))
    pdf.ln(2)


def _note(pdf: FPDF, text: str) -> None:
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(100, 100, 100)
    pdf.multi_cell(0, 5, txt(text), **NEXT_LINE)
    pdf.set_text_color(0, 0, 0)


def build_report_pdf(s: dict, critical_rows, incidents, generated_by: str, now: datetime) -> bytes:
    pdf = ReportPDF()
    pdf.set_title("ThreatLens threat intelligence report")
    pdf.set_author("ThreatLens")
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 20)
    pdf.cell(0, 10, "Threat Intelligence Report", **NEXT_LINE)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 6, txt(f"Generated {now:%Y-%m-%d %H:%M} UTC by {generated_by}. Covers current posture and the last 7 days."), **NEXT_LINE)
    pdf.set_text_color(0, 0, 0)

    _heading(pdf, "1. Executive summary")
    risk = s["risk"]
    band = severity_label(risk["score"])
    pdf.set_font("Helvetica", "B", 28)
    pdf.set_text_color(*BAND_RGB[band])
    pdf.cell(24, 14, str(risk["score"]))
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 14, f"/ 100   {band.upper()} RISK", **NEXT_LINE)
    pdf.set_text_color(0, 0, 0)
    p = risk["parts"]
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, f"Exposure {p['exposure']}/50, alert pressure {p['alert_pressure']}/30, incident load {p['incident_load']}/20.", **NEXT_LINE)
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(0, 6, "Key findings", **NEXT_LINE)
    pdf.set_font("Helvetica", "", 10)
    for finding in key_findings(s):
        pdf.multi_cell(0, 5.5, txt(f"- {finding}"), **NEXT_LINE)
    pdf.ln(2)
    _table(
        pdf,
        ["Measure", "Value"],
        [
            ["Active indicators", f"{s['indicators']['active']:,}"],
            ["Critical indicators", f"{s['indicators']['bands']['critical']:,}"],
            ["Open alerts (critical / all)", f"{s['open_alerts']['critical']:,} / {sum(s['open_alerts'].values()):,}"],
            ["Open incidents", f"{s['incidents']['open']:,}"],
            ["Internal sightings, 7 days", f"{s['sightings']['last_7_days']:,} on {s['sightings']['hosts']} hosts"],
        ],
        (70, 30),
        ("LEFT", "RIGHT"),
    )

    _heading(pdf, "2. Severity distribution")
    total = sum(s["indicators"]["bands"].values()) or 1
    _table(
        pdf,
        ["Band", "Indicators", "Share"],
        [[b.capitalize(), f"{n:,}", share(n, total)] for b, n in s["indicators"]["bands"].items()],
        (40, 30, 30),
        ("LEFT", "RIGHT", "RIGHT"),
    )

    _heading(pdf, "3. Internal exposure (last 7 days)")
    if s["sightings"]["top_hosts"]:
        _table(
            pdf,
            ["Host", "Sightings of known-bad indicators"],
            [[h["host"], h["sightings"]] for h in s["sightings"]["top_hosts"]],
            (50, 50),
            ("LEFT", "RIGHT"),
        )
    else:
        _note(pdf, "No internal sightings in the period.")

    _heading(pdf, "4. Open incidents")
    if incidents:
        _table(
            pdf,
            ["#", "Title", "Status", "Severity", "Owner"],
            [[i.id, short(i.title, 60), i.status.value.replace("_", " "), i.severity_label, i.owner or "-"] for i in incidents],
            (8, 92, 25, 20, 25),
            ("LEFT", "LEFT", "LEFT", "LEFT", "LEFT"),
        )
    else:
        _note(pdf, "No open incidents.")

    _heading(pdf, "5. Most critical indicators")
    if critical_rows:
        _table(
            pdf,
            ["Indicator", "Type", "Score", "Sources"],
            [[short(ind.value), ind.type.value.replace("_", " "), ind.severity_score, ", ".join(sorted(feeds or []))] for ind, feeds in critical_rows],
            (80, 25, 15, 50),
            ("LEFT", "LEFT", "RIGHT", "LEFT"),
        )
    else:
        _note(pdf, "No indicators currently score 80 or more.")
    _note(pdf, "TLP:RED intelligence is never included in reports.")

    _heading(pdf, "6. Top malware families")
    if s["top_malware"]:
        _table(
            pdf,
            ["Family", "Indicators"],
            [[m["name"], f"{m['count']:,}"] for m in s["top_malware"]],
            (60, 30),
            ("LEFT", "RIGHT"),
        )
    else:
        _note(pdf, "Search index unavailable when this report was generated.")

    _heading(pdf, "7. Intelligence feed health")
    _table(
        pdf,
        ["Feed", "Status", "Last poll (UTC)", "Last result"],
        [
            [
                f["name"],
                "OK" if f["ok"] else "ATTENTION",
                f["last_polled_at"].strftime("%Y-%m-%d %H:%M") if f["last_polled_at"] else "never",
                short(f["last_status"] or "-", 40),
            ]
            for f in s["feeds"]
        ],
        (35, 22, 35, 78),
        ("LEFT", "LEFT", "LEFT", "LEFT"),
    )

    _heading(pdf, "Appendix: how the scores are calculated")
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 5, txt(METHODOLOGY), **NEXT_LINE)
    return bytes(pdf.output())
