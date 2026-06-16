"""
modules/reporting.py
====================
Structured report writer for AutoReconX.

Generates THREE files per scan inside ./reports/<domain>_<timestamp>/ :
  1. report.txt   – Clean human-readable text report
  2. report.html  – Pretty HTML report (open in any browser)
  3. report.json  – Raw machine-readable data

Every finding includes a SIMPLE ENGLISH explanation so a non-technical
reader can understand what it means.
"""
from __future__ import annotations

import html
import json
import os
import shutil
import webbrowser
import zipfile
from datetime import datetime
from typing import Any, Dict, List, Tuple

REPORTS_DIR = "reports"


# ---------------------------------------------------------------------------
# Plain-English explanations
# ---------------------------------------------------------------------------
EXPLAIN = {
    "target":        "The website (domain) that was scanned.",
    "scan_time":     "The date and time when this scan was performed.",
    "ip":            "The numeric address of the server hosting this website. "
                     "Every website is actually a computer with an IP address; "
                     "the domain name is just a friendly label for it.",
    "accessible_ip": "Whether the website also opens when we visit it directly "
                     "by IP address instead of the domain name. 'Yes' usually "
                     "means only one website is hosted on that server.",
    "url_status":    "The HTTP response code returned when visiting the website "
                     "by name. 200 means OK, 301/302 means redirected, "
                     "403/404 means blocked or not found, 500 means server error.",
    "ip_status":     "Same as URL status but when visiting directly by IP address.",
    "same_content":  "True means the page shown by domain and by IP is identical "
                     "(single-site server). False means the server hosts multiple "
                     "websites and shows different content per domain.",
    "server":        "The web-server software running the site (Apache, Nginx, "
                     "IIS, etc.). Knowing it helps identify possible vulnerabilities.",
    "powered_by":    "The backend technology / language powering the site "
                     "(PHP, ASP.NET, Express, etc.) if the server reveals it.",
    "cms":           "The Content Management System used to build the site "
                     "(WordPress, Joomla, Drupal, Shopify, …). 'Unknown' means "
                     "no obvious CMS signature was found.",
    "ports":         "Open network ports tell us which services (web, mail, ssh, "
                     "database, etc.) are reachable on the server. Each open port "
                     "is an entry point that must be properly secured.",
    "subdomains":    "Additional hostnames belonging to the same domain "
                     "(e.g. mail.example.com, admin.example.com). They often "
                     "expose extra services or staging environments that the "
                     "main site hides.",
}

PORT_INFO = {
    21:   ("FTP",       "Old file-transfer protocol. Sends passwords in plain text – risky."),
    22:   ("SSH",       "Secure remote shell. Should be limited to trusted IPs."),
    23:   ("Telnet",    "Insecure remote shell – plain-text. Should be disabled."),
    25:   ("SMTP",      "Outgoing mail server."),
    53:   ("DNS",       "Domain Name System – translates names to IPs."),
    80:   ("HTTP",      "Normal (unencrypted) website traffic."),
    110:  ("POP3",      "Old email retrieval protocol."),
    143:  ("IMAP",      "Email retrieval protocol."),
    443:  ("HTTPS",     "Encrypted website traffic (secure)."),
    445:  ("SMB",       "Windows file sharing – dangerous if exposed to internet."),
    3306: ("MySQL",     "Database server – should NEVER be open to the public."),
    3389: ("RDP",       "Windows Remote Desktop – frequent attack target."),
    5432: ("PostgreSQL","Database server – should NEVER be open to the public."),
    6379: ("Redis",     "In-memory database – should NEVER be open to the public."),
    8080: ("HTTP-alt",  "Alternate web port, often used for admin panels."),
    8443: ("HTTPS-alt", "Alternate secure web port, often admin panels."),
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _explain_port(port: int) -> str:
    return PORT_INFO.get(port, ("", "Unknown / non-standard service."))[1]


def _row(label: str, value: Any, explain: str = "") -> Tuple[str, str, str]:
    return (label, "" if value in (None, "") else str(value), explain)


def _section_lines(rows: List[Tuple[str, str, str]]) -> List[str]:
    """Format rows as a fixed-width text table with explanations underneath."""
    out = []
    width = max((len(r[0]) for r in rows), default=10)
    for label, value, explain in rows:
        out.append(f"  {label.ljust(width)} : {value}")
        if explain:
            out.append(f"  {' ' * width}   ↳ {explain}")
    return out


# ---------------------------------------------------------------------------
# Data → rows (shared by TXT and HTML)
# ---------------------------------------------------------------------------
def _build_sections(domain: str, data: Dict[str, Any]) -> Dict[str, List[Tuple[str, str, str]]]:
    res  = data.get("resolution", {}) or {}
    acc  = data.get("accessibility", {}) or {}
    srv  = data.get("server", {}) or {}
    cms  = data.get("cms", {}) or {}

    ips  = res.get("ips") or []
    ip_value = ", ".join(ips) if ips else res.get("error", "n/a")

    overview = [
        _row("Target",     domain,                              EXPLAIN["target"]),
        _row("Scan time",  datetime.now().strftime("%Y-%m-%d %H:%M:%S"), EXPLAIN["scan_time"]),
        _row("IP address", ip_value,                            EXPLAIN["ip"]),
    ]

    accessibility = [
        _row("Accessible via IP", "Yes" if acc.get("accessible_via_ip") else "No",
             EXPLAIN["accessible_ip"]),
        _row("URL HTTP status",   acc.get("url_status", "n/a"), EXPLAIN["url_status"]),
        _row("IP HTTP status",    acc.get("ip_status",  "n/a"), EXPLAIN["ip_status"]),
        _row("Same content",      acc.get("same_content","n/a"),EXPLAIN["same_content"]),
    ]

    technology = [
        _row("Web server",   srv.get("server",     "Unknown"), EXPLAIN["server"]),
        _row("Powered by",   srv.get("powered_by", "Unknown"), EXPLAIN["powered_by"]),
        _row("CMS detected", cms.get("name",       "Unknown"), EXPLAIN["cms"]),
    ]

    return {"Overview": overview, "Accessibility": accessibility, "Technology": technology}


def _ports_rows(data: Dict[str, Any]) -> List[Tuple[int, str, str, str, str]]:
    ports = (data.get("ports", {}) or {}).get("open", []) or []
    rows  = []
    for p in ports:
        port = int(p.get("port", 0))
        svc  = p.get("service") or PORT_INFO.get(port, ("", ""))[0] or "unknown"
        ver  = p.get("version") or ""
        rows.append((port, svc, ver, _explain_port(port), p.get("state", "open")))
    return rows


def _subs_list(data: Dict[str, Any]) -> List[str]:
    return list((data.get("subdomains", {}) or {}).get("found", []) or [])


# ---------------------------------------------------------------------------
# TXT report
# ---------------------------------------------------------------------------
def _render_txt(domain: str, data: Dict[str, Any]) -> str:
    sections = _build_sections(domain, data)
    lines: List[str] = []

    bar = "=" * 78
    sub = "-" * 78
    lines += [bar,
              f"  AutoReconX Scan Report  ·  {domain}",
              bar, ""]

    for title, rows in sections.items():
        lines.append(f"[ {title} ]")
        lines += _section_lines(rows)
        lines.append("")

    # Ports
    lines.append("[ Open Ports ]")
    ports = (data.get("ports", {}) or {})
    if ports.get("scanner") == "skipped":
        lines.append("  (skipped)")
    else:
        rows = _ports_rows(data)
        if not rows:
            lines.append("  No open ports detected.")
        else:
            lines.append(f"  Found {len(rows)} open port(s). {EXPLAIN['ports']}")
            lines.append("")
            lines.append(f"  {'Port':<6} {'Service':<12} {'Version':<20} Meaning")
            lines.append(f"  {sub[2:]}")
            for port, svc, ver, expl, _state in rows:
                lines.append(f"  {port:<6} {svc:<12} {ver[:20]:<20} {expl}")
    lines.append("")

    # Subdomains
    lines.append("[ Subdomains ]")
    subs_info = (data.get("subdomains", {}) or {})
    if subs_info.get("source") == "skipped":
        lines.append("  (skipped)")
    else:
        subs = _subs_list(data)
        if not subs:
            lines.append("  No subdomains discovered.")
        else:
            lines.append(f"  Found {len(subs)} subdomain(s) "
                         f"(source: {subs_info.get('source','?')}). {EXPLAIN['subdomains']}")
            lines.append("")
            for i, s in enumerate(subs, 1):
                lines.append(f"   {i:>3}. {s}")
    lines.append("")

    lines += [bar,
              "  End of report  ·  For AUTHORIZED security testing only.",
              bar]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------
_HTML_CSS = """
*{box-sizing:border-box}
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.55}
.wrap{max-width:980px;margin:0 auto}
h1{color:#38bdf8;border-bottom:2px solid #1e293b;padding-bottom:10px;margin-bottom:4px}
.sub{color:#94a3b8;margin-bottom:28px;font-size:14px}
h2{color:#facc15;margin-top:32px;border-left:4px solid #facc15;padding-left:10px}
table{width:100%;border-collapse:collapse;margin-top:10px;background:#1e293b;border-radius:8px;overflow:hidden}
th,td{padding:10px 14px;text-align:left;border-bottom:1px solid #334155;vertical-align:top}
th{background:#0f172a;color:#7dd3fc;font-size:13px;text-transform:uppercase;letter-spacing:.5px}
tr:last-child td{border-bottom:none}
.label{color:#7dd3fc;font-weight:600;width:180px}
.explain{color:#94a3b8;font-size:13px;margin-top:4px;font-style:italic}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600}
.ok{background:#14532d;color:#86efac}
.bad{background:#7f1d1d;color:#fca5a5}
.warn{background:#78350f;color:#fcd34d}
footer{margin-top:40px;padding-top:16px;border-top:1px solid #334155;color:#64748b;font-size:13px;text-align:center}
code{background:#0f172a;padding:2px 6px;border-radius:4px;color:#fcd34d}
"""

def _pill(value: Any, good_when_true: bool = True) -> str:
    if isinstance(value, bool):
        cls = "ok" if value == good_when_true else "bad"
        return f'<span class="pill {cls}">{"Yes" if value else "No"}</span>'
    return html.escape(str(value))


def _render_html(domain: str, data: Dict[str, Any]) -> str:
    sections = _build_sections(domain, data)
    parts: List[str] = []
    parts.append(f"<!doctype html><html><head><meta charset='utf-8'>"
                 f"<title>AutoReconX Report · {html.escape(domain)}</title>"
                 f"<style>{_HTML_CSS}</style></head><body><div class='wrap'>")
    parts.append(f"<h1>AutoReconX Scan Report</h1>")
    parts.append(f"<div class='sub'>Target: <code>{html.escape(domain)}</code> "
                 f"&nbsp;·&nbsp; Generated: "
                 f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>")

    for title, rows in sections.items():
        parts.append(f"<h2>{html.escape(title)}</h2><table>")
        for label, value, explain in rows:
            parts.append(
                f"<tr><td class='label'>{html.escape(label)}</td>"
                f"<td>{html.escape(value) if value else '<em>n/a</em>'}"
                f"<div class='explain'>{html.escape(explain)}</div></td></tr>"
            )
        parts.append("</table>")

    # Ports
    parts.append("<h2>Open Ports</h2>")
    ports_info = data.get("ports", {}) or {}
    if ports_info.get("scanner") == "skipped":
        parts.append("<p><em>Skipped.</em></p>")
    else:
        rows = _ports_rows(data)
        if not rows:
            parts.append("<p>No open ports detected.</p>")
        else:
            parts.append(f"<p>Found <b>{len(rows)}</b> open port(s). "
                         f"<span class='explain'>{html.escape(EXPLAIN['ports'])}</span></p>")
            parts.append("<table><tr><th>Port</th><th>Service</th><th>Version</th>"
                         "<th>What it means</th></tr>")
            for port, svc, ver, expl, _state in rows:
                parts.append(
                    f"<tr><td><b>{port}</b></td><td>{html.escape(svc)}</td>"
                    f"<td>{html.escape(ver)}</td><td>{html.escape(expl)}</td></tr>"
                )
            parts.append("</table>")

    # Subdomains
    parts.append("<h2>Subdomains</h2>")
    subs_info = data.get("subdomains", {}) or {}
    if subs_info.get("source") == "skipped":
        parts.append("<p><em>Skipped.</em></p>")
    else:
        subs = _subs_list(data)
        if not subs:
            parts.append("<p>No subdomains discovered.</p>")
        else:
            parts.append(f"<p>Found <b>{len(subs)}</b> subdomain(s) "
                         f"(source: <code>{html.escape(str(subs_info.get('source','?')))}</code>). "
                         f"<span class='explain'>{html.escape(EXPLAIN['subdomains'])}</span></p>")
            parts.append("<table><tr><th>#</th><th>Subdomain</th></tr>")
            for i, s in enumerate(subs, 1):
                parts.append(f"<tr><td>{i}</td><td><code>{html.escape(s)}</code></td></tr>")
            parts.append("</table>")

    parts.append("<footer>AutoReconX v2.1 · For AUTHORIZED security testing only.</footer>")
    parts.append("</div></body></html>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def _zip_folder(folder: str, zip_path: str) -> str:
    """Zip every file inside `folder` into `zip_path` (flat structure)."""
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(folder):
            for name in files:
                if name.endswith(".zip"):
                    continue  # don't zip the zip itself
                full = os.path.join(root, name)
                arc  = os.path.relpath(full, folder)
                zf.write(full, arcname=arc)
    return zip_path


def open_in_browser(path: str) -> bool:
    """Best-effort: open a file path in the user's default app (browser / OS)."""
    try:
        return webbrowser.open(f"file://{os.path.abspath(path)}")
    except Exception:
        return False


def save_report(
    domain: str,
    data: Dict[str, Any],
    base_dir: str = REPORTS_DIR,
    make_zip: bool = True,
    auto_open: bool = False,
) -> Dict[str, str]:
    """
    Save report.txt, report.html and report.json under
    ./reports/<domain>_<YYYYMMDD_HHMMSS>/.

    When `make_zip=True` (default) a single `<domain>_<ts>.zip` bundle of
    the whole run is also created — that is the "one-click download" file
    the user can grab/share.

    When `auto_open=True`, the HTML report is opened in the default browser
    immediately so the user gets a one-click view + the zip side-by-side.

    Returns a dict of {kind: path}, including 'zip' when make_zip=True.
    """
    safe_domain = domain.replace("/", "_").replace(":", "_")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    folder = os.path.join(base_dir, f"{safe_domain}_{ts}")
    os.makedirs(folder, exist_ok=True)

    paths = {
        "txt":  os.path.join(folder, "report.txt"),
        "html": os.path.join(folder, "report.html"),
        "json": os.path.join(folder, "report.json"),
    }

    with open(paths["txt"], "w", encoding="utf-8") as f:
        f.write(_render_txt(domain, data))
    with open(paths["html"], "w", encoding="utf-8") as f:
        f.write(_render_html(domain, data))
    with open(paths["json"], "w", encoding="utf-8") as f:
        json.dump({"target": domain,
                   "scan_time": datetime.now().isoformat(timespec="seconds"),
                   "results": data}, f, indent=2, default=str)

    if make_zip:
        zip_path = os.path.join(folder, f"{safe_domain}_{ts}.zip")
        _zip_folder(folder, zip_path)
        paths["zip"] = zip_path

    if auto_open:
        open_in_browser(paths["html"])

    return paths

