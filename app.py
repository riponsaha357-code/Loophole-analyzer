"""
Streamlit UI for the Website Security Loophole Analyzer.

Tabs:
- New Scan: enter a URL, run checks, view severity metrics and expanders.
- Scan History: load past reports from MySQL or local JSON storage.
"""

import logging
from datetime import UTC, datetime
from html import escape

import streamlit as st

from database import get_scan_history, ping, save_scan_result
from pptx_generator import generate_presentation_pptx
from scanner import URLValidationError, calculate_security_score, run_scan

logger = logging.getLogger(__name__)

st.set_page_config(
    page_title="Website Security Loophole Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Custom CSS for Modern Cybersecurity UI
# ---------------------------------------------------------------------------
CUSTOM_CSS = """
<style>
/* Modern styling tokens */
:root {
    --accent-blue: #3b82f6;
    --accent-red: #ef4444;
    --accent-amber: #f59e0b;
    --accent-green: #10b981;
}

/* Hero container */
.hero-box {
    background: linear-gradient(135deg, rgba(30, 41, 59, 0.7) 0%, rgba(15, 23, 42, 0.9) 100%);
    border: 1px solid rgba(255, 255, 255, 0.1);
    border-radius: 14px;
    padding: 24px 28px;
    margin-bottom: 24px;
    box-shadow: 0 4px 20px -2px rgba(0, 0, 0, 0.25);
}

.hero-title {
    font-size: 2.1rem;
    font-weight: 700;
    margin: 0;
    letter-spacing: -0.02em;
    display: flex;
    align-items: center;
    gap: 12px;
    border: none !important;
    outline: none !important;
    user-select: none;
}
.hero-title::after, .hero-title::before {
    display: none !important;
    content: none !important;
    border: none !important;
}

.hero-subtitle {
    color: #94a3b8;
    font-size: 0.95rem;
    margin-top: 6px;
    margin-bottom: 14px;
}

.status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: rgba(16, 185, 129, 0.15);
    border: 1px solid rgba(16, 185, 129, 0.35);
    color: #34d399;
    padding: 4px 12px;
    border-radius: 9999px;
    font-size: 0.78rem;
    font-weight: 600;
    letter-spacing: 0.03em;
}

/* Metric Cards */
.metric-card {
    background: rgba(30, 41, 59, 0.5);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 10px;
    padding: 14px 16px;
    text-align: center;
    transition: transform 0.15s ease, border-color 0.15s ease;
}
.metric-card:hover {
    border-color: rgba(255, 255, 255, 0.2);
    transform: translateY(-2px);
}
.metric-card.high { border-top: 3px solid #ef4444; }
.metric-card.medium { border-top: 3px solid #f97316; }
.metric-card.low { border-top: 3px solid #eab308; }
.metric-card.info { border-top: 3px solid #3b82f6; }

.metric-num {
    font-size: 1.9rem;
    font-weight: 700;
    margin-top: 4px;
}

/* Severity Badges */
.badge {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 6px;
    font-size: 0.75rem;
    font-weight: 700;
    color: #ffffff !important;
}
.badge-high { background-color: #dc2626; }
.badge-medium { background-color: #ea580c; }
.badge-low { background-color: #ca8a04; color: #111 !important; }
.badge-info { background-color: #2563eb; }

/* Status Pills */
.status-tag {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 0.75rem;
    font-weight: 700;
}
.status-pass { background-color: rgba(16, 185, 129, 0.2); color: #34d399; }
.status-fail { background-color: rgba(239, 68, 68, 0.2); color: #f87171; }
.status-error { background-color: rgba(100, 116, 139, 0.2); color: #cbd5e1; }

/* Security Health Score Card */
.score-box {
    background: linear-gradient(135deg, rgba(15, 23, 42, 0.85) 0%, rgba(30, 41, 59, 0.95) 100%);
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 12px;
    padding: 18px 24px;
    margin-bottom: 20px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}
.score-badge {
    font-size: 2.3rem;
    font-weight: 800;
}
.score-details {
    display: flex;
    flex-direction: column;
}
</style>
"""

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

SEVERITY_ORDER = ("High", "Medium", "Low", "Info")
SEVERITY_COLORS = {
    "High": "🔴",
    "Medium": "🟠",
    "Low": "🟡",
    "Info": "🔵",
}


@st.cache_data(ttl=300, show_spinner=False)
def cached_run_scan(url: str) -> dict:
    """Reuse scan results for the same URL for 5 minutes (no extra network I/O)."""
    return run_scan(url.strip())


def render_security_score(score_data: dict) -> None:
    """Display the overall Security Health Score (0-100) card."""
    score = score_data.get("score", 100)
    risk = score_data.get("risk_level", "Low Risk")
    color = score_data.get("color", "#10b981")
    verdict = score_data.get("verdict", "Good Security Posture")

    st.markdown(
        f'''
        <div class="score-box" style="border-left: 5px solid {color};">
            <div class="score-details">
                <span style="font-size: 0.82rem; color: #94a3b8; font-weight: 700; letter-spacing: 0.05em; text-transform: uppercase;">
                    🛡️ Overall Security Posture
                </span>
                <span style="font-size: 1.25rem; font-weight: 700; color: #ffffff; margin-top: 3px;">
                    {verdict} — <span style="color: {color};">{risk}</span>
                </span>
            </div>
            <div style="text-align: right;">
                <div class="score-badge" style="color: {color};">{score}<span style="font-size: 1.2rem; color: #64748b;">/100</span></div>
            </div>
        </div>
        ''',
        unsafe_allow_html=True,
    )


def format_timestamp(value) -> str:
    """Pretty-print MySQL or JSON datetimes for the history table."""
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(value) if value else "—"


def render_metrics(summary: dict) -> None:
    """Show four severity metric cards with modern cybersecurity styling."""
    cols = st.columns(4)
    classes = {"High": "high", "Medium": "medium", "Low": "low", "Info": "info"}
    for column, severity in zip(cols, SEVERITY_ORDER):
        val = int(summary.get(severity, 0))
        color_icon = SEVERITY_COLORS[severity]
        cls = classes.get(severity, "info")
        with column:
            st.markdown(
                f"""
                <div class="metric-card {cls}">
                    <div style="font-size: 0.85rem; color: #94a3b8; font-weight: 600;">
                        {color_icon} {severity.upper()} FINDINGS
                    </div>
                    <div class="metric-num">{val}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def render_findings(findings: list[dict]) -> None:
    """Render each check result inside an expander, grouped by severity."""
    if not findings:
        st.info("No findings to display.")
        return

    grouped: dict[str, list[dict]] = {key: [] for key in SEVERITY_ORDER}
    for item in findings:
        severity = str(item.get("severity", "Info")).title()
        grouped.setdefault(severity if severity in grouped else "Info", []).append(item)

    for severity in SEVERITY_ORDER:
        items = grouped.get(severity, [])
        if not items:
            continue
        st.subheader(f"{SEVERITY_COLORS[severity]} {severity} Priority ({len(items)})")
        for finding in items:
            status = finding.get("status", "Unknown")
            status_indicator = (
                "🟢 PASS" if status == "Pass"
                else ("🟡 WARNING" if status in ("Warning", "Warn")
                else ("🔴 FAIL" if status == "Fail"
                else "⚪ " + status.upper()))
            )
            title = f"{status_indicator} | {finding.get('check_name', 'Check')}"
            with st.expander(title, expanded=severity == "High"):
                st.markdown(f"**Severity:** {_severity_badge(finding.get('severity', '—'))}", unsafe_allow_html=True)
                st.markdown(f"**Status:** `{status}`")
                st.markdown("**Evidence**")
                st.info(finding.get("evidence") or "—")
                st.markdown("**Remediation**")
                st.success(finding.get("remediation") or "—")


def _severity_badge(severity: str) -> str:
    label = escape(str(severity or "Info"))
    css = {
        "High": "badge-high",
        "Medium": "badge-medium",
        "Low": "badge-low",
        "Info": "badge-info",
        "Error": "badge-info",
    }.get(label, "badge-info")
    return f'<span class="badge {css}">{label}</span>'


def generate_html_report(report: dict) -> str:
    """Build a downloadable HTML security assessment report with severity badges."""
    url = escape(str(report.get("url", "")))
    scanned_at = escape(str(report.get("scanned_at") or datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")))
    findings = report.get("findings") or []
    summary = report.get("summary") or {}
    high = int(summary.get("High", 0))
    medium = int(summary.get("Medium", 0))
    low = int(summary.get("Low", 0))
    info = int(summary.get("Info", 0))

    rows = []
    for item in findings:
        rows.append(
            "<tr>"
            f"<td>{escape(str(item.get('check_name', '')))}</td>"
            f"<td>{escape(str(item.get('status', '')))}</td>"
            f"<td>{_severity_badge(str(item.get('severity', 'Info')))}</td>"
            f"<td>{escape(str(item.get('evidence', '')))}</td>"
            f"<td>{escape(str(item.get('remediation', '')))}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Security Assessment Report</title>
  <style>
    :root {{
        --bg: #f4f7fb; --card: #ffffff; --text: #1f2937; --muted: #6b7280;
        --line: #e5e7eb; --high: #dc2626; --medium: #ea580c; --low: #ca8a04; --info: #2563eb;
    }}
    body {{ font-family: Segoe UI, Arial, sans-serif; margin: 0; background: var(--bg); color: var(--text); }}
    .wrap {{ max-width: 1100px; margin: 0 auto; padding: 32px 20px 48px; }}
    h1 {{ margin: 0 0 8px; }}
    h2 {{ margin: 28px 0 12px; }}
    .meta {{ background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 16px 20px; }}
    .meta p {{ margin: 6px 0; }}
    .muted {{ color: var(--muted); }}
    .cards {{ display: flex; gap: 12px; margin: 16px 0; flex-wrap: wrap; }}
    .card {{ background: var(--card); min-width: 120px; padding: 14px; border: 1px solid var(--line); border-radius: 12px; text-align: center; }}
    .card strong {{ display: block; margin-bottom: 6px; }}
    table {{ border-collapse: collapse; width: 100%; background: var(--card); border-radius: 12px; overflow: hidden; }}
    th, td {{ border-bottom: 1px solid var(--line); padding: 10px 12px; vertical-align: top; text-align: left; }}
    th {{ background: #eef2ff; }}
    .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; color: #fff; }}
    .badge-high {{ background: var(--high); }}
    .badge-medium {{ background: var(--medium); }}
    .badge-low {{ background: var(--low); color: #111; }}
    .badge-info {{ background: var(--info); }}
    .disclaimer {{ background: #fff7ed; border: 1px solid #fed7aa; border-radius: 12px; padding: 12px 16px; color: #7c2d12; }}
    </style>
</head>
<body>
    <div class="wrap">
    <h1>Website Security Assessment Report</h1>
    <p class="muted">Configuration scan results for an authorized target.</p>
    <div class="meta">
    <p><strong>Target URL:</strong> {url}</p>
    <p><strong>Scan date/time:</strong> {scanned_at}</p>
    <p><strong>Total findings:</strong> {len(findings)}</p>
    </div>
    <h2>Severity summary</h2>
    <div class="cards">
    <div class="card">{_severity_badge("High")}<strong>{high}</strong></div>
    <div class="card">{_severity_badge("Medium")}<strong>{medium}</strong></div>
    <div class="card">{_severity_badge("Low")}<strong>{low}</strong></div>
    <div class="card">{_severity_badge("Info")}<strong>{info}</strong></div>
    </div>
    <h2>Findings</h2>
    <table>
    <thead>
        <tr><th>Check</th><th>Status</th><th>Severity</th><th>Evidence</th><th>Remediation</th></tr>
    </thead>
    <tbody>
        {''.join(rows)}
    </tbody>
    </table>
    <h2>Disclaimer</h2>
    <p class="disclaimer">
    This is a basic security misconfiguration checker. It does not discover every vulnerability
    and a Pass result does not prove that a website is secure. Error or timeout results are not
    confirmed vulnerabilities. Scan only authorized targets.
    </p>
</div>
</body>
</html>
"""


def generate_csv_report(report: dict) -> str:
    """Build a downloadable CSV security assessment report."""
    import csv
    import io

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Check Name", "Status", "Severity", "Evidence", "Remediation"])
    for item in report.get("findings", []):
        writer.writerow([
            item.get("check_name", ""),
            item.get("status", ""),
            item.get("severity", ""),
            item.get("evidence", ""),
            item.get("remediation", ""),
        ])
    return output.getvalue()


def generate_pdf_report(report: dict) -> bytes:
    """Build a downloadable PDF security assessment report using ReportLab."""
    import io

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36,
    )
    styles = getSampleStyleSheet()
    story = []

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#1e293b"),
        alignment=0,
    )
    meta_style = ParagraphStyle(
        "ReportMeta",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#475569"),
    )
    cell_style = ParagraphStyle(
        "ReportCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#1e293b"),
    )
    header_style = ParagraphStyle(
        "ReportHeaderCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    story.append(Paragraph("🛡️ Website Security Assessment Report", title_style))
    story.append(Spacer(1, 10))

    url = report.get("url", "—")
    scanned_at = report.get("scanned_at", "—")
    summary = report.get("summary", {})
    sec_score = report.get("security_score") or {}
    score_val = sec_score.get("score", 100)
    risk_level = sec_score.get("risk_level", "Low Risk")
    verdict = sec_score.get("verdict", "Good Security Posture")

    score_badge_style = ParagraphStyle(
        "ReportScoreBadge",
        parent=styles["Normal"],
        fontSize=13,
        leading=17,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#0f172a"),
    )
    
    score_html = (
        f"<b>Overall Security Health Score:</b> "
        f"<font color='{'#dc2626' if score_val < 60 else ('#ea580c' if score_val < 85 else '#16a34a')}'>"
        f"<b>{score_val}/100</b> ({risk_level} — {verdict})</font>"
    )
    story.append(Paragraph(score_html, score_badge_style))
    story.append(Spacer(1, 8))

    summary_text = (
        f"<b>Target URL:</b> {url}<br/>"
        f"<b>Scan Date/Time:</b> {scanned_at}<br/>"
        f"<b>Finding Breakdown:</b> High: {summary.get('High', 0)} | "
        f"Medium: {summary.get('Medium', 0)} | "
        f"Low: {summary.get('Low', 0)} | "
        f"Info: {summary.get('Info', 0)}"
    )
    story.append(Paragraph(summary_text, meta_style))
    story.append(Spacer(1, 15))

    table_data = [[
        Paragraph("Check", header_style),
        Paragraph("Status", header_style),
        Paragraph("Severity", header_style),
        Paragraph("Evidence", header_style),
        Paragraph("Remediation", header_style),
    ]]

    for f in report.get("findings", []):
        sev = str(f.get("severity", "Info")).title()
        table_data.append([
            Paragraph(f.get("check_name", ""), cell_style),
            Paragraph(f.get("status", ""), cell_style),
            Paragraph(sev, cell_style),
            Paragraph(str(f.get("evidence", ""))[:300], cell_style),
            Paragraph(str(f.get("remediation", ""))[:300], cell_style),
        ])

    table = Table(table_data, colWidths=[90, 45, 50, 180, 175])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(table)
    story.append(Spacer(1, 15))

    disclaimer = (
        "<b>Disclaimer:</b> This is a passive security misconfiguration checker. "
        "A Pass result does not guarantee that a website is secure. Error results are not "
        "confirmed vulnerabilities. Scan only authorized targets."
    )
    story.append(Paragraph(disclaimer, meta_style))

    doc.build(story)
    return buffer.getvalue()


def render_sidebar() -> None:
    """Render informative sidebar with system health, rules, and quick information."""
    with st.sidebar:
        st.markdown("### 🛡️ System Dashboard")
        db_ok = ping()
        if db_ok:
            st.success("🟢 MySQL Database: Active")
        else:
            st.info("🟡 Storage: JSON Fallback (`scans/`)")

        st.markdown("---")
        st.markdown("#### 🔍 Active Security Checks (15)")
        checks = [
            "HTTPS Transport Availability",
            "SSL/TLS Certificate Validity & Cipher",
            "Defensive Security Headers",
            "Cookie Security Attributes",
            "Server Banner Disclosure",
            "Exposed Directory Indexes",
            "Sensitive Configuration Files",
            "Insecure Mixed Content",
            "JS Injection & XSS Protection",
            "URL Masking & Shortener Detection",
            "Image & Sticker Parameter Analysis",
            "CORS Misconfiguration Check",
            "HTTP to HTTPS Redirect Enforcement",
            "Dangerous HTTP Methods (OPTIONS)",
            "Subresource Integrity (SRI) Check",
        ]
        for c in checks:
            st.markdown(f"• `{c}`")

        st.markdown("---")
        st.markdown("#### 🔒 Safe Testing Policy")
        st.caption(
            "• Read-only requests only\\n"
            "• SSRF defense enabled\\n"
            "• Internal subnets rejected\\n"
            "• 5-second socket timeouts"
        )
        st.markdown("---")
        st.caption("Internship Project for **Zabingo Softwares**")


def main() -> None:
    render_sidebar()

    # Hero Header Section
    st.markdown(
        """
        <div class="hero-box">
            <div class="hero-title">
                🛡️ Website Security Loophole Analyzer
            </div>
            <div class="hero-subtitle">
                Automated passive configuration auditing and vulnerability assessment for web infrastructure.
            </div>
            <div class="status-pill">
                🔒 SSRF PROTECTION ACTIVE | SAFE READ-ONLY MODE
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if "target_input" not in st.session_state:
        st.session_state.target_input = ""
    if "last_report" not in st.session_state:
        st.session_state.last_report = None

    scan_tab, history_tab = st.tabs(["🚀 New Security Scan", "📜 Scan History"])

    with scan_tab:
        st.markdown("##### 🎯 Target Specification")
        url_col, btn_col1, btn_col2 = st.columns([3, 1, 1])

        with btn_col1:
            if st.button("Preset: example.com", use_container_width=True):
                st.session_state.target_input = "https://example.com"
        with btn_col2:
            if st.button("Preset: httpbin.org", use_container_width=True):
                st.session_state.target_input = "https://httpbin.org"

        with url_col:
            url = st.text_input(
                "Target URL",
                value=st.session_state.target_input,
                placeholder="https://example.com",
                help="Public http(s) URLs only. Private and loopback hosts are rejected.",
                label_visibility="collapsed",
            )

        run_clicked = st.button("⚡ Run Security Scan", type="primary", use_container_width=False)

        if run_clicked:
            target_to_scan = url.strip()
            if not target_to_scan:
                st.error("Please enter a valid website URL to scan.")
            else:
                try:
                    progress_text = st.empty()
                    progress_bar = st.progress(0)

                    def update_progress(done: int, total: int):
                        pct = int((done / total) * 100)
                        progress_bar.progress(pct)
                        progress_text.caption(f"⚡ Running parallel checks: {done}/{total} completed ({pct}%)")

                    progress_text.caption("🔍 Validating target URL and initiating parallel security probes...")
                    allowed = st.session_state.get("allowed_domains")
                    report = run_scan(target_to_scan, progress_callback=update_progress, allowed_domains=allowed)
                    progress_bar.progress(100)
                    progress_text.empty()
                    progress_bar.empty()

                    st.session_state.last_report = report
                    try:
                        save_scan_result(
                            report["url"],
                            report["findings"],
                            report["summary"],
                            security_score=report.get("security_score"),
                        )
                        st.success(f"Security scan complete for {report['url']}")
                    except (OSError, RuntimeError, ValueError) as exc:
                        logger.error("Failed to save scan history for %s: %s", report["url"], exc)
                        st.warning(f"Scan complete for {report['url']}, but history could not be saved: {exc}")
                except URLValidationError as exc:
                    st.error(f"Validation Error: {exc}")

        report = st.session_state.last_report
        if report:
            st.markdown("---")
            st.markdown(f"#### 📊 Scan Results for `{report['url']}`")
            score_data = report.get("security_score") or calculate_security_score(report["summary"])
            render_security_score(score_data)
            render_metrics(report["summary"])

            high_count = int(report["summary"].get("High", 0))
            if high_count > 0:
                st.error(
                    f"🚨 **HIGH-RISK VULNERABILITY ALERT:** Detected **{high_count} Critical High-Risk finding(s)** on this target! "
                    f"Immediate remediation is strongly recommended to protect web services against exploitation."
                )

            st.markdown("<br/>", unsafe_allow_html=True)

            # High-Risk filter & toggle option
            filter_col1, filter_col2 = st.columns([3, 1])
            with filter_col1:
                filter_choice = st.radio(
                    "Filter Findings View:",
                    options=["All Findings", "🚨 High-Risk Only", "⚠️ High & Medium Only"],
                    horizontal=True,
                    key="findings_view_filter",
                )
            with filter_col2:
                st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)
                if high_count > 0:
                    st.caption(f"🚨 **{high_count} High-Risk Issue{'s' if high_count > 1 else ''}**")
                else:
                    st.caption("✅ **0 High-Risk Issues**")

            display_findings = report["findings"]
            if filter_choice == "🚨 High-Risk Only":
                display_findings = [f for f in display_findings if str(f.get("severity", "")).title() == "High"]
                if not display_findings:
                    st.success("✅ No High-Risk findings identified on this target.")
            elif filter_choice == "⚠️ High & Medium Only":
                display_findings = [f for f in display_findings if str(f.get("severity", "")).title() in ("High", "Medium")]
                if not display_findings:
                    st.success("✅ No High or Medium findings identified on this target.")

            render_findings(display_findings)

            html_report = generate_html_report(report)
            csv_report = generate_csv_report(report)
            host = report.get("url", "scan").replace("https://", "").replace("http://", "").split("/")[0]
            safe_host = "".join(ch if ch.isalnum() or ch in "-._" else "_" for ch in host) or "scan"

            st.markdown("---")
            st.markdown("##### 📥 Export Assessment Reports")
            dl_col1, dl_col2, dl_col3, dl_col4 = st.columns(4)
            with dl_col1:
                st.download_button(
                    label="📄 Download HTML",
                    data=html_report,
                    file_name=f"security_report_{safe_host}.html",
                    mime="text/html",
                    use_container_width=True,
                )
            with dl_col2:
                st.download_button(
                    label="📊 Download CSV",
                    data=csv_report,
                    file_name=f"security_report_{safe_host}.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
            with dl_col3:
                pdf_report = generate_pdf_report(report)
                st.download_button(
                    label="📕 Download PDF",
                    data=pdf_report,
                    file_name=f"security_report_{safe_host}.pdf",
                    mime="application/pdf",
                    use_container_width=True,
                )
            with dl_col4:
                try:
                    dynamic_pptx = generate_presentation_pptx(report)
                    st.download_button(
                        label="📽️ Presentation (PPTX)",
                        data=dynamic_pptx,
                        file_name=f"security_presentation_{safe_host}.pptx",
                        mime="application/vnd.openxmlformats-officedocument.presentationml.presentation",
                        use_container_width=True,
                    )
                except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
                    logger.warning("Could not generate PPTX presentation for %s: %s", report.get("url", ""), exc)
                    st.caption("⚠️ PPTX presentation export unavailable")

    with history_tab:
        st.subheader("📜 Historical Security Reports")
        backend_note = "MySQL" if ping() else "Local JSON Storage (`scans/`)"
        st.caption(f"Storage backend: **{backend_note}**")

        history = get_scan_history(limit=50)
        if not history:
            st.info("No scans saved yet. Run a scan from the New Scan tab.")
        else:
            for doc in history:
                scanned_at = format_timestamp(doc.get("scanned_at"))
                label = f"{doc.get('url', 'Unknown URL')}  ·  {scanned_at}"
                with st.expander(label):
                    summary = doc.get("summary") or {}
                    score_data = doc.get("security_score") or calculate_security_score(summary)
                    render_security_score(score_data)
                    render_metrics(summary)
                    st.caption(f"Total Findings: {doc.get('finding_count', len(doc.get('findings') or []))}")
                    render_findings(doc.get("findings") or [])
                    history_report = {
                        "url": doc.get("url", ""),
                        "findings": doc.get("findings") or [],
                        "summary": summary,
                        "scanned_at": scanned_at,
                    }
                    h_col1, h_col2, h_col3 = st.columns(3)
                    with h_col1:
                        st.download_button(
                            label="📄 HTML Report",
                            data=generate_html_report(history_report),
                            file_name="security_report.html",
                            mime="text/html",
                            key=f"dl_html_{doc.get('_id')}",
                            use_container_width=True,
                        )
                    with h_col2:
                        st.download_button(
                            label="📊 CSV Report",
                            data=generate_csv_report(history_report),
                            file_name="security_report.csv",
                            mime="text/csv",
                            key=f"dl_csv_{doc.get('_id')}",
                            use_container_width=True,
                        )
                    with h_col3:
                        st.download_button(
                            label="📕 PDF Report",
                            data=generate_pdf_report(history_report),
                            file_name="security_report.pdf",
                            mime="application/pdf",
                            key=f"dl_pdf_{doc.get('_id')}",
                            use_container_width=True,
                        )


if __name__ == "__main__":
    main()
