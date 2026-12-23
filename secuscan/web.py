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
    <h2>{{ labels['web.history_title'] }}</h2>
    {% if scans %}
      <div class="table-wrap">
        <table>
          <thead><tr><th>{{ labels['web.col_date'] }}</th><th>{{ labels['web.col_target'] }}</th><th>{{ labels['web.col_risk'] }}</th><th>{{ labels['web.col_findings'] }}</th><th>{{ labels['web.col_report'] }}</th></tr></thead>
          <tbody>
          {% for scan in scans %}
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
    "language",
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
        scans = list_history(directory)[:20]
        total_findings = sum(scan["total_findings"] for scan in scans)
        high_risk = sum(
            scan["risk_level"] in {"critique", "haute", "critical", "high"}
            for scan in scans
        )
        context = _dashboard_context(locale, "dashboard")
        context.update(
            title=translate("web.history_title", locale),
            scans=scans,
            total_findings=total_findings,
            high_risk=high_risk,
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
