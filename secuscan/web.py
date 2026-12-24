"""Local, read-only SecuScan dashboard with English/French interface."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from flask import Flask, abort, render_template_string, request, url_for

from .history import default_history_dir, list_history, load_history
from .i18n import normalize_language, translate

DASHBOARD_TEMPLATE = """
<!doctype html>
<html lang="{{ language }}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }} · SecuScan</title>
  <style>
    :root { color-scheme: dark; --bg:#0b1220; --panel:#121d30; --line:#26364d;
            --text:#edf3fb; --muted:#9aabc0; --accent:#65b6ff; }
    * { box-sizing:border-box; }
    body { margin:0; background:var(--bg); color:var(--text);
           font:15px/1.55 system-ui,-apple-system,sans-serif; }
    main { width:min(1080px, calc(100% - 32px)); margin:36px auto 64px; }
    header { margin-bottom:28px; display:flex; justify-content:space-between;
             align-items:flex-start; gap:18px; flex-wrap:wrap; }
    h1 { margin:0 0 6px; font-size:clamp(27px,5vw,38px); }
    h2 { margin:0 0 16px; font-size:20px; }
    p { margin:5px 0; }
    .muted { color:var(--muted); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr));
            gap:14px; margin:22px 0 30px; }
    .panel, .metric { background:var(--panel); border:1px solid var(--line);
                       border-radius:14px; padding:18px; }
    .metric strong { display:block; font-size:29px; }
    .metric span { color:var(--muted); font-size:13px; }
    .table-wrap { overflow-x:auto; border:1px solid var(--line); border-radius:14px; }
    table { width:100%; border-collapse:collapse; min-width:620px; }
    th, td { text-align:left; padding:14px 16px; border-bottom:1px solid var(--line); }
    th { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.06em; }
    tr:last-child td { border-bottom:0; }
    a { color:var(--accent); text-decoration:none; }
    a:hover { text-decoration:underline; }
    .tag { display:inline-block; border:1px solid var(--line); border-radius:999px;
           padding:3px 9px; font-size:12px; }
    .finding { border:1px solid var(--line); border-radius:12px; padding:16px;
               margin:12px 0; background:var(--panel); }
    .finding h3 { margin:0 0 8px; font-size:16px; }
    .finding p { overflow-wrap:anywhere; }
    .back { display:inline-block; margin-bottom:20px; }
    .empty { text-align:center; padding:38px 18px; }
    code { overflow-wrap:anywhere; color:#c9ddf5; }
    .languages { display:flex; gap:10px; align-items:center; white-space:nowrap; }
    .languages a[aria-current="true"] { color:var(--text); font-weight:700; }
    .filters { display:grid; grid-template-columns:minmax(180px,2fr) minmax(150px,1fr) auto auto;
               gap:12px; align-items:end; margin:18px 0; padding:16px;
               background:var(--panel); border:1px solid var(--line); border-radius:14px; }
    .field { display:grid; gap:6px; }
    .field label { color:var(--muted); font-size:13px; }
    input, select, .filter-button { min-height:42px; border:1px solid var(--line);
               border-radius:9px; padding:9px 12px; background:#0b1628; color:var(--text);
               font:inherit; }
    .filter-button { background:#1c4770; border-color:#2c659a; cursor:pointer; }
    .filter-clear { padding:10px 4px; white-space:nowrap; }
    .result-count { color:var(--muted); margin:0 0 12px; font-size:13px; }
    .trend { margin:0 0 30px; }
    .trend-list { list-style:none; margin:0; padding:0; display:grid; gap:10px; }
    .trend-item { display:grid; grid-template-columns:minmax(100px,1fr) 3fr auto; gap:12px; align-items:center; }
    .trend-target { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--muted); font-size:13px; }
    .trend-track { height:13px; overflow:hidden; border-radius:999px; background:#26364d; }
    .trend-bar { display:block; height:100%; min-width:2px; border-radius:999px; background:var(--accent); }
    .trend-value { min-width:2ch; text-align:right; font-variant-numeric:tabular-nums; font-size:13px; }
    @media (max-width:520px) { .trend-item { grid-template-columns:minmax(90px,1fr) 2fr auto; gap:8px; } }
    .pagination { display:flex; align-items:center; justify-content:space-between;
                  gap:12px; margin:18px 0; flex-wrap:wrap; }
    .page-link { display:inline-block; border:1px solid var(--line); border-radius:9px;
                 padding:8px 13px; background:var(--panel); }
    .page-link[aria-disabled="true"] { opacity:.45; pointer-events:none; }
    .page-status { color:var(--muted); font-size:13px; }
    @media (max-width:720px) {
      .filters { grid-template-columns:1fr 1fr; }
      .filters .field:first-child { grid-column:1 / -1; }
    }
    @media (max-width:420px) { .filters { grid-template-columns:1fr; } .filters .field:first-child { grid-column:auto; } }
  </style>
</head>
<body>
<main>
  <header>
    <div>
      <h1>SecuScan</h1>
      <p class="muted">{{ labels['web.subtitle'] }}</p>
    </div>
    <nav class="languages" aria-label="{{ labels['web.language'] }}">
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
      <div class="metric"><strong>{{ scans|length }}</strong><span>{{ labels['web.scans_recorded'] }}</span></div>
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
          <span class="trend-track" role="img" aria-label="{{ scan.total_findings }} {{ labels['web.col_findings'] }}"><span class="trend-bar" style="width:{{ scan.bar_width }}%"></span></span>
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
  <p class="muted" style="margin-top:28px;font-size:12px">{{ labels['web.footer'] }}</p>
</main>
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
    "apply_filters", "clear_filters", "results_count", "no_filter_results",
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
    app.config["JSON_AS_ASCII"] = False
    directory = Path(history_dir or default_history_dir()).expanduser()
    default_language = normalize_language(language)

    @app.get("/")
    def dashboard():
        locale = normalize_language(request.args.get("lang", default_language))
        scans = list_history(directory)
        recent_scans = scans[:20]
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
