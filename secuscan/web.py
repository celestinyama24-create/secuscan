"""Local, read-only SecuScan dashboard with English/French interface."""
from __future__ import annotations

import csv
from io import StringIO
from pathlib import Path
import secrets
from typing import Optional
from urllib.parse import urlsplit

from flask import Flask, Response, abort, g, render_template_string, request, url_for

from .history import default_history_dir, list_history, load_history
from .i18n import normalize_language, translate

DASHBOARD_TEMPLATE = """
<!doctype html>
<html lang="{{ language }}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }} · SecuScan</title>
  <style nonce="{{ csp_nonce }}">
    :root {
      color-scheme: dark;
      --bg:#080f1d; --surface:#101b2d; --surface-raised:#142238;
      --line:#263952; --text:#edf5ff; --muted:#91a5bf;
      --accent:#48b4ff; --accent-strong:#1687df; --glow:rgba(30,144,255,.16);
      --shadow:0 18px 48px rgba(0,0,0,.22);
    }
    :root[data-theme="light"] {
      color-scheme:light;
      --bg:#f3f6fb; --surface:#ffffff; --surface-raised:#f7faff;
      --line:#dce5f0; --text:#142238; --muted:#64758b;
      --accent:#087ac7; --accent-strong:#0868a9; --glow:rgba(8,122,199,.10);
      --shadow:0 16px 40px rgba(22,48,79,.08);
    }
    * { box-sizing:border-box; }
    html { min-height:100%; background:var(--bg); }
    body {
      min-height:100vh; margin:0; color:var(--text);
      background:radial-gradient(ellipse at 12% 0%,var(--glow),transparent 38%),var(--bg);
      font:15px/1.6 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
      letter-spacing:.005em;
    }
    main { width:min(1240px,calc(100% - 48px)); margin:0 auto; padding:38px 0 64px; }
    header {
      display:flex; justify-content:space-between; align-items:center; gap:20px;
      flex-wrap:wrap; padding:20px 24px; margin-bottom:30px;
      background:linear-gradient(120deg,var(--surface),var(--surface-raised));
      border:1px solid var(--line); border-radius:20px; box-shadow:var(--shadow);
    }
    .brand-lockup { display:flex; align-items:center; gap:15px; }
    .brand-mark {
      display:grid; place-items:center; width:48px; height:48px; flex:0 0 48px;
      border-radius:15px; color:white; font-weight:900; font-size:22px;
      background:linear-gradient(145deg,#55c6ff,#1768cf);
      box-shadow:0 8px 24px rgba(27,133,220,.3);
    }
    h1 { margin:0 0 2px; font-size:clamp(25px,4vw,34px); line-height:1.15; letter-spacing:-.045em; }
    h2 { margin:0 0 16px; font-size:19px; letter-spacing:-.025em; }
    h3 { letter-spacing:-.015em; }
    p { margin:5px 0; }
    .muted { color:var(--muted); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:16px; margin:22px 0 30px; }
    .panel,.metric {
      position:relative; overflow:hidden; background:var(--surface);
      border:1px solid var(--line); border-radius:18px; padding:22px;
      box-shadow:var(--shadow);
    }
    .metric { min-height:126px; display:flex; flex-direction:column; justify-content:center; gap:8px; }
    .metric:before { content:""; position:absolute; inset:0 auto 0 0; width:3px; background:linear-gradient(#53c7ff,#2476d3); }
    .metric strong { display:block; font-size:clamp(27px,4vw,34px); line-height:1.1; letter-spacing:-.04em; font-variant-numeric:tabular-nums; }
    .metric span { color:var(--muted); font-size:13px; font-weight:600; }
    .table-wrap { overflow-x:auto; border:1px solid var(--line); border-radius:16px; background:var(--surface); box-shadow:var(--shadow); }
    table { width:100%; border-collapse:collapse; min-width:620px; }
    th,td { text-align:left; padding:15px 18px; border-bottom:1px solid var(--line); }
    th { color:var(--muted); background:var(--surface-raised); font-size:11px; text-transform:uppercase; letter-spacing:.09em; font-weight:750; }
    td { font-size:14px; }
    tbody tr { transition:background .18s ease; }
    tbody tr:hover { background:var(--surface-raised); }
    tr:last-child td { border-bottom:0; }
    a { color:var(--accent); text-decoration:none; font-weight:600; }
    a:hover { color:var(--accent-strong); text-decoration:underline; }
    .tag { display:inline-flex; align-items:center; border:1px solid var(--line); border-radius:999px; padding:4px 10px; font-size:11px; font-weight:750; letter-spacing:.035em; background:var(--surface-raised); }
    .finding { border:1px solid var(--line); border-radius:16px; padding:19px; margin:13px 0; background:var(--surface); box-shadow:var(--shadow); }
    .finding h3 { margin:0 0 10px; font-size:16px; }
    .finding p { overflow-wrap:anywhere; }
    .back { display:inline-flex; margin:0 0 18px; padding:9px 13px; border:1px solid var(--line); border-radius:10px; background:var(--surface); }
    .empty { text-align:center; padding:46px 20px; }
    code { overflow-wrap:anywhere; color:var(--accent); font-size:.92em; }
    .languages { display:flex; gap:12px; align-items:center; white-space:nowrap; flex-wrap:wrap; }
    .languages a { padding:6px 8px; border-radius:8px; }
    .languages a[aria-current="true"] { color:var(--text); background:var(--surface-raised); font-weight:800; }
    .theme-toggle { min-width:38px; min-height:36px; border:1px solid var(--line); border-radius:10px; background:var(--surface-raised); color:var(--text); cursor:pointer; font:inherit; }
    .filters { display:grid; grid-template-columns:minmax(180px,2fr) minmax(150px,1fr) auto auto; gap:12px; align-items:end; margin:18px 0; padding:18px; background:var(--surface); border:1px solid var(--line); border-radius:16px; box-shadow:var(--shadow); }
    .field { display:grid; gap:7px; }
    .field label { color:var(--muted); font-size:12px; font-weight:700; }
    input,select,.filter-button { min-height:44px; border:1px solid var(--line); border-radius:10px; padding:10px 13px; background:var(--bg); color:var(--text); font:inherit; }
    input:focus,select:focus,button:focus-visible,a:focus-visible { outline:3px solid var(--glow); outline-offset:2px; border-color:var(--accent); }
    .filter-button { background:linear-gradient(135deg,#1687df,#245cc4); color:#fff; border:0; padding-inline:20px; font-weight:750; cursor:pointer; }
    .filter-clear { padding:10px 4px; white-space:nowrap; }
    .result-count { color:var(--muted); margin:0 0 12px; font-size:13px; }
    .trend { margin:0 0 30px; }
    .trend-list { list-style:none; margin:0; padding:0; display:grid; gap:13px; }
    .trend-item { display:grid; grid-template-columns:minmax(100px,1fr) 3fr auto; gap:14px; align-items:center; }
    .trend-target { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--muted); font-size:12px; }
     .trend-progress { display:block; width:100%; height:12px; border:0; border-radius:999px; overflow:hidden; background:var(--surface-raised); accent-color:#248bd8; }
    .trend-progress::-webkit-progress-bar { background:var(--surface-raised); border-radius:999px; }
    .trend-progress::-webkit-progress-value { background:linear-gradient(90deg,#36b8ed,#3677e5); border-radius:999px; }
    .trend-progress::-moz-progress-bar { background:linear-gradient(90deg,#36b8ed,#3677e5); border-radius:999px; }
    .trend-value { min-width:2ch; text-align:right; font-variant-numeric:tabular-nums; font-size:13px; }
    .pagination { display:flex; align-items:center; justify-content:space-between; gap:12px; margin:18px 0; flex-wrap:wrap; }
    .page-link { display:inline-flex; border:1px solid var(--line); border-radius:10px; padding:9px 14px; background:var(--surface); }
    .page-link[aria-disabled="true"] { opacity:.45; pointer-events:none; }
    .page-status { color:var(--muted); font-size:13px; }
    .page-footer { margin-top:28px; font-size:12px; }
    @media (max-width:720px) {
      main { width:min(100% - 28px,1240px); padding-top:16px; }
      header { padding:17px; border-radius:16px; }
      .filters { grid-template-columns:1fr 1fr; }
      .filters .field:first-child { grid-column:1 / -1; }
      .panel,.metric { padding:18px; }
    }
    @media (max-width:520px) { .trend-item { grid-template-columns:minmax(90px,1fr) 2fr auto; gap:8px; } .languages { gap:5px; } }
    @media (max-width:420px) { .filters { grid-template-columns:1fr; } .filters .field:first-child { grid-column:auto; } .brand-mark { width:42px; height:42px; flex-basis:42px; } }
    @media (prefers-reduced-motion:reduce) { *,*::before,*::after { scroll-behavior:auto!important; transition:none!important; } }
  </style>
</head>
<body>
<main>
  <header>
    <div class="brand-lockup">
      <span class="brand-mark" aria-hidden="true">S</span>
      <div>
        <h1>SecuScan</h1>
        <p class="muted">{{ labels['web.subtitle'] }}</p>
      </div>
    </div>
    <nav class="languages" aria-label="{{ labels['web.language'] }}">
      <button class="theme-toggle" id="theme-toggle" type="button" aria-label="Toggle color theme" title="Toggle color theme">◐</button>
      <span class="muted">{{ labels['web.language'] }}:</span>
      <a href="{{ language_urls['en'] }}" lang="en" aria-current="{{ 'true' if language == 'en' else 'false' }}">EN</a>
      <a href="{{ language_urls['fr'] }}" lang="fr" aria-current="{{ 'true' if language == 'fr' else 'false' }}">FR</a>
      <a href="{{ language_urls['es'] }}" lang="es" aria-current="{{ 'true' if language == 'es' else 'false' }}">ES</a>
      <a href="{{ language_urls['de'] }}" lang="de" aria-current="{{ 'true' if language == 'de' else 'false' }}">DE</a>
    </nav>
  </header>
  {% if report %}
    <a class="back" href="{{ url_for('dashboard', lang=language) }}">{{ labels['web.back'] }}</a>
    <section class="panel">
      <h2>{{ labels['web.detail_title'] }}</h2>
      <p><strong>{{ labels['web.target'] }} :</strong> <code>{{ report.get('target', '-') }}</code></p>
      <p><strong>{{ labels['web.date'] }} :</strong> {{ report.get('generated_at', '-') }}</p>
      <p><strong>{{ labels['web.identifier'] }} :</strong> <code>{{ scan_id }}</code></p>
      <p><strong>{{ labels['web.version'] }} :</strong> {{ report.get('version', '-') }}</p>
    </section>
    <div class="grid">
      <div class="metric"><strong>{{ summary.get('total_findings', 0) }}</strong><span>{{ labels['web.findings_detected'] }}</span></div>
      <div class="metric"><strong>{{ risk_labels.get(summary.get('risk_level', 'none'), summary.get('risk_level', 'none'))|upper }}</strong><span>{{ labels['web.max_risk'] }}</span></div>
      {% for severity, count in summary.get('by_severity', {}).items() %}
      <div class="metric"><strong>{{ count }}</strong><span>{{ severity_labels.get(severity, severity|capitalize) }}</span></div>
      {% endfor %}
    </div>
    <h2>{{ labels['web.security_findings'] }}</h2>
    {% for finding in report.get('findings', []) %}
      <article class="finding">
        <h3>{{ finding.get('rule', labels['web.unknown_rule']) }} <span class="tag">{{ severity_labels.get(finding.get('severity'), finding.get('severity', labels['web.unspecified'])) }}</span></h3>
        <p><strong>{{ labels['web.location'] }} :</strong> <code>{{ finding.get('file', '-') }}{% if finding.get('line') %}:{{ finding.get('line') }}{% endif %}</code></p>
        <p>{{ finding.get('message', '-') }}</p>
        <p><strong>{{ labels['web.recommendation'] }} :</strong> {{ finding.get('fix', '-') }}</p>
      </article>
    {% else %}
      <section class="panel empty"><h2>{{ labels['web.no_findings'] }}</h2><p class="muted">{{ labels['web.no_findings_detail'] }}</p></section>
    {% endfor %}
  {% else %}
    <div class="grid">
      <div class="metric"><strong>{{ filtered_scans|length }}</strong><span>{{ labels['web.scans_recorded'] }}</span></div>
      <div class="metric"><strong>{{ total_findings }}</strong><span>{{ labels['web.findings_last_scans'] }}</span></div>
      <div class="metric"><strong>{{ high_risk }}</strong><span>{{ labels['web.high_risk_scans'] }}</span></div>
    </div>
    {% if trend_scans %}
    <section class="panel trend" aria-labelledby="trend-title">
      <h2 id="trend-title">{{ labels['web.trend_title'] }}</h2>
      <p class="muted">{{ labels['web.trend_description'] }}</p>
      <ol class="trend-list" aria-label="{{ labels['web.trend_title'] }}">
        {% for scan in trend_scans %}
        <li class="trend-item">
          <span class="trend-target" title="{{ scan.target }}">{{ scan.date_label }} · {{ scan.target }}</span>
          <progress class="trend-progress" value="{{ scan.bar_width }}" max="100" aria-label="{{ scan.total_findings }} {{ labels['web.col_findings'] }}"></progress>
          <strong class="trend-value">{{ scan.total_findings }}</strong>
        </li>
        {% endfor %}
      </ol>
    </section>
    {% endif %}
    <h2>{{ labels['web.history_title'] }}</h2>
    <form class="filters" method="get" action="{{ url_for('dashboard') }}">
      <input type="hidden" name="lang" value="{{ language }}">
      <div class="field">
        <label for="scan-search">{{ labels['web.search'] }}</label>
        <input id="scan-search" type="search" name="q" value="{{ search_query }}"
               placeholder="{{ labels['web.search_placeholder'] }}">
      </div>
      <div class="field">
        <label for="risk-filter">{{ labels['web.filter_risk'] }}</label>
        <select id="risk-filter" name="risk">
          <option value="" {% if not risk_filter %}selected{% endif %}>{{ labels['web.risk_all'] }}</option>
          {% for value, label in risk_options %}
          <option value="{{ value }}" {% if risk_filter == value %}selected{% endif %}>{{ label }}</option>
          {% endfor %}
        </select>
      </div>
      <button class="filter-button" type="submit">{{ labels['web.apply_filters'] }}</button>
      <a class="filter-clear" href="{{ url_for('dashboard', lang=language) }}">{{ labels['web.clear_filters'] }}</a>
      <a class="filter-clear" href="{{ url_for('export_history', lang=language, q=search_query or None, risk=risk_filter or None) }}">{{ labels['web.export_csv'] }}</a>
    </form>
    <p class="result-count">{{ labels['web.results_count'].format(count=filtered_scans|length) }}</p>
    {% if filtered_scans %}
      <div class="table-wrap">
        <table>
          <thead><tr><th>{{ labels['web.col_date'] }}</th><th>{{ labels['web.col_target'] }}</th><th>{{ labels['web.col_risk'] }}</th><th>{{ labels['web.col_findings'] }}</th><th>{{ labels['web.col_report'] }}</th></tr></thead>
          <tbody>
          {% for scan in page_scans %}
            <tr>
              <td>{{ scan.generated_at or '-' }}</td>
              <td><code>{{ scan.target or '-' }}</code></td>
              <td><span class="tag">{{ risk_labels.get(scan.risk_level, scan.risk_level) }}</span></td>
              <td>{{ scan.total_findings }}</td>
              <td><a href="{{ url_for('scan_detail', scan_id=scan.id, lang=language) }}">{{ labels['web.view'] }}</a></td>
            </tr>
          {% endfor %}
          </tbody>
        </table>
      </div>
      <nav class="pagination" aria-label="{{ labels['web.pagination'] }}">
        {% if previous_url %}
        <a class="page-link" href="{{ previous_url }}">{{ labels['web.previous'] }}</a>
        {% else %}
        <span class="page-link" aria-disabled="true">{{ labels['web.previous'] }}</span>
        {% endif %}
        <span class="page-status">{{ labels['web.page_status'].format(page=page_number, pages=page_count, count=filtered_scans|length) }}</span>
        {% if next_url %}
        <a class="page-link" href="{{ next_url }}">{{ labels['web.next'] }}</a>
        {% else %}
        <span class="page-link" aria-disabled="true">{{ labels['web.next'] }}</span>
        {% endif %}
      </nav>
    {% elif scans %}
      <section class="panel empty"><h2>{{ labels['web.no_filter_results'] }}</h2></section>
    {% else %}
      <section class="panel empty">
        <h2>{{ labels['web.no_scans'] }}</h2>
        <p class="muted">{{ labels['web.first_scan'] }}</p>
      </section>
    {% endif %}
  {% endif %}
  <p class="muted page-footer">{{ labels['web.footer'] }}</p>
</main>
<script nonce="{{ csp_nonce }}">
  (function () {
    const root = document.documentElement;
    const toggle = document.getElementById("theme-toggle");
    if (!toggle) return;
    let saved = null;
    try { saved = localStorage.getItem("secuscan-theme"); } catch (_) {}
    if (saved === "light" || saved === "dark") root.dataset.theme = saved;
    toggle.addEventListener("click", function () {
      const next = root.dataset.theme === "light" ? "dark" : "light";
      root.dataset.theme = next;
      try { localStorage.setItem("secuscan-theme", next); } catch (_) {}
    });
  }());
</script>
</body>
</html>
"""

_WEB_KEYS = (
    "subtitle", "back", "detail_title", "target", "date", "identifier", "version",
    "findings_detected", "max_risk", "security_findings", "location", "recommendation",
    "unknown_rule", "unspecified", "no_findings", "no_findings_detail", "scans_recorded",
    "findings_last_scans", "high_risk_scans", "history_title", "col_date", "col_target",
    "col_risk", "col_findings", "col_report", "view", "no_scans", "first_scan", "footer",
    "language", "search", "search_placeholder", "filter_risk", "risk_all",
    "apply_filters", "clear_filters", "export_csv", "results_count", "no_filter_results",
    "pagination", "previous", "next", "page_status", "trend_title", "trend_description",
)


def _dashboard_context(language: str, endpoint: str, scan_id: Optional[str] = None) -> dict:
    labels = {f"web.{key}": translate(f"web.{key}", language) for key in _WEB_KEYS}
    severity_labels = {
        severity: translate(f"severity.{severity}", language)
        for severity in ("critique", "haute", "moyenne", "faible", "info")
    }
    risk_labels = {
        risk: translate("web.risk." + risk, language)
        for risk in ("none", "critique", "haute", "moyenne", "faible", "info")
    }
    risk_labels["aucun"] = risk_labels["none"]
    risk_labels["critical"] = risk_labels["critique"]
    risk_labels["high"] = risk_labels["haute"]
    risk_labels["medium"] = risk_labels["moyenne"]
    risk_labels["low"] = risk_labels["faible"]
    urls = {}
    for locale in ("en", "fr", "es", "de"):
        values = {"lang": locale}
        if scan_id is not None:
            values["scan_id"] = scan_id
        urls[locale] = url_for(endpoint, **values)
    return {
        "language": language,
        "labels": labels,
        "severity_labels": severity_labels,
        "risk_labels": risk_labels,
        "language_urls": urls,
    }


def create_app(history_dir: Optional[Path] = None, language: str = "en") -> Flask:
    """Create the read-only local dashboard; English is the default language."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = None

    @app.context_processor
    def inject_csp_nonce() -> dict:
        """Expose the request-scoped nonce to the dashboard template."""
        return {"csp_nonce": g.csp_nonce}

    @app.before_request
    def validate_host_header() -> None:
        """Reject unexpected Host values and create a per-response CSP nonce."""
        g.csp_nonce = secrets.token_urlsafe(18)
        # Parse the complete authority instead of splitting on the last colon.
        # Accessing .port also rejects non-numeric and out-of-range ports.
        try:
            parsed_host = urlsplit("//" + request.host)
            hostname = parsed_host.hostname
            _ = parsed_host.port
        except ValueError:
            abort(400)
        if (
            hostname not in {"127.0.0.1", "localhost"}
            or parsed_host.username is not None
            or parsed_host.password is not None
            or parsed_host.path
            or parsed_host.query
            or parsed_host.fragment
            or parsed_host.netloc.endswith(":")
        ):
            abort(400)

    @app.after_request
    def add_security_headers(response: Response) -> Response:
        """Harden responses that may contain locally stored scan information."""
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; base-uri 'none'; object-src 'none'; "
            "frame-ancestors 'none'; form-action 'self'; img-src 'none'; "
            f"connect-src 'none'; style-src 'nonce-{g.csp_nonce}'; "
            f"script-src 'nonce-{g.csp_nonce}'"
        )
        response.headers.setdefault("Cache-Control", "no-store")
        return response
    app.config["JSON_AS_ASCII"] = False
    directory = Path(history_dir or default_history_dir()).expanduser()
    default_language = normalize_language(language)

    @app.get("/")
    def dashboard():
        locale = normalize_language(request.args.get("lang", default_language))
        scans = list_history(directory)
        search_query = request.args.get("q", "").strip()[:120]
        risk_filter = request.args.get("risk", "").strip().lower()
        risk_groups = {
            "critique": {"critique", "critical"},
            "haute": {"haute", "high"},
            "moyenne": {"moyenne", "medium"},
            "faible": {"faible", "low"},
            "info": {"info"},
            "none": {"aucun", "none", "inconnu", "unknown"},
        }
        if risk_filter not in risk_groups:
            risk_filter = ""
        filtered_scans = [
            scan for scan in scans
            if (not search_query or search_query.casefold() in str(scan.get("target", "")).casefold())
            and (not risk_filter or str(scan.get("risk_level", "")).casefold() in risk_groups[risk_filter])
        ]
        recent_scans = filtered_scans[:20]
        risk_options = [
            (value, translate("web.risk." + key, locale))
            for value, key in (
                ("critique", "critique"), ("haute", "haute"),
                ("moyenne", "moyenne"), ("faible", "faible"),
                ("info", "info"), ("none", "none"),
            )
        ]
        try:
            page_number = max(1, int(request.args.get("page", "1")))
        except (TypeError, ValueError):
            page_number = 1
        page_count = max(1, (len(filtered_scans) + 19) // 20)
        page_number = min(page_number, page_count)
        page_scans = filtered_scans[(page_number - 1) * 20:page_number * 20]

        def page_url(number):
            return url_for(
                "dashboard", lang=locale, q=search_query or None,
                risk=risk_filter or None, page=number,
            )

        trend_source = list(reversed(filtered_scans[:10]))
        max_trend_findings = max((scan["total_findings"] for scan in trend_source), default=0)
        trend_scans = [
            {
                **scan,
                "date_label": str(scan.get("generated_at", ""))[:10] or "-",
                "bar_width": round(scan["total_findings"] / max_trend_findings * 100)
                if max_trend_findings else 0,
            }
            for scan in trend_source
        ]
        total_findings = sum(scan["total_findings"] for scan in recent_scans)
        high_risk = sum(
            scan["risk_level"] in {"critique", "haute", "critical", "high"}
            for scan in recent_scans
        )
        context = _dashboard_context(locale, "dashboard")
        context.update(
            title=translate("web.history_title", locale),
            scans=scans,
            filtered_scans=filtered_scans,
            page_scans=page_scans,
            page_number=page_number,
            page_count=page_count,
            previous_url=page_url(page_number - 1) if page_number > 1 else None,
            next_url=page_url(page_number + 1) if page_number < page_count else None,
            search_query=search_query,
            risk_filter=risk_filter,
            risk_options=risk_options,
            total_findings=total_findings,
            high_risk=high_risk,
            trend_scans=trend_scans,
            report=None,
        )
        return render_template_string(DASHBOARD_TEMPLATE, **context)

    @app.get("/export.csv")
    def export_history():
        """Export the complete filtered history as spreadsheet-safe CSV."""
        scans = list_history(directory)
        search_query = request.args.get("q", "").strip()[:120]
        risk_filter = request.args.get("risk", "").strip().lower()
        risk_groups = {
            "critique": {"critique", "critical"},
            "haute": {"haute", "high"},
            "moyenne": {"moyenne", "medium"},
            "faible": {"faible", "low"},
            "info": {"info"},
            "none": {"aucun", "none", "inconnu", "unknown"},
        }
        if risk_filter not in risk_groups:
            risk_filter = ""
        filtered = [
            scan for scan in scans
            if (not search_query or search_query.casefold() in str(scan.get("target", "")).casefold())
            and (not risk_filter or str(scan.get("risk_level", "")).casefold() in risk_groups[risk_filter])
        ]

        def safe_cell(value):
            text = str(value if value is not None else "")
            # Spreadsheet applications may ignore leading whitespace/control
            # characters before interpreting a cell as a formula.
            candidate = text.lstrip().lstrip("\ufeff").lstrip()
            if text.startswith(("\t", "\r", "\n")) or candidate.startswith(("=", "+", "-", "@")):
                return "'" + text
            return text

        output = StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(("Scan ID", "Date UTC", "Target", "Risk level", "Findings"))
        for scan in filtered:
            writer.writerow(safe_cell(scan.get(key, "")) for key in (
                "id", "generated_at", "target", "risk_level", "total_findings"
            ))
        response = Response("\ufeff" + output.getvalue(), content_type="text/csv; charset=utf-8")
        response.headers["Content-Disposition"] = 'attachment; filename="secuscan-history.csv"'
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/scan/<scan_id>")
    def scan_detail(scan_id: str):
        try:
            report = load_history(scan_id, directory)
        except (OSError, ValueError):
            abort(404)
        locale = normalize_language(request.args.get("lang", report.get("language", default_language)))
        context = _dashboard_context(locale, "scan_detail", scan_id)
        context.update(
            title=translate("web.detail_title", locale),
            report=report,
            summary=report.get("summary", {}),
            scan_id=scan_id,
        )
        return render_template_string(DASHBOARD_TEMPLATE, **context)

    return app


def run_web_server(history_dir: Optional[Path] = None, port: int = 5000) -> None:
    """Start the dashboard on the loopback interface only."""
    app = create_app(history_dir)
    app.run(host="127.0.0.1", port=port, debug=False)
