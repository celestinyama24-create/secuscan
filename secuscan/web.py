"""Tableau de bord web local pour consulter l'historique SecuScan."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from flask import Flask, abort, render_template_string

from .history import default_history_dir, list_history, load_history

DASHBOARD_TEMPLATE = """
<!doctype html>
<html lang="fr">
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
    header { margin-bottom:28px; }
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
  </style>
</head>
<body>
<main>
  <header>
    <h1>SecuScan</h1>
    <p class="muted">Tableau de bord de sécurité · consultation locale</p>
  </header>
  {% if report %}
    <a class="back" href="{{ url_for('dashboard') }}">← Retour à l'historique</a>
    <section class="panel">
      <h2>Détail de l'analyse</h2>
      <p><strong>Cible :</strong> <code>{{ report.get('target', '-') }}</code></p>
      <p><strong>Date :</strong> {{ report.get('generated_at', '-') }}</p>
      <p><strong>Identifiant :</strong> <code>{{ scan_id }}</code></p>
      <p><strong>Version :</strong> {{ report.get('version', '-') }}</p>
    </section>
    <div class="grid">
      <div class="metric"><strong>{{ summary.get('total_findings', 0) }}</strong><span>Constats détectés</span></div>
      <div class="metric"><strong>{{ summary.get('risk_level', 'aucun')|upper }}</strong><span>Niveau de risque maximal</span></div>
      {% for severity, count in summary.get('by_severity', {}).items() %}
      <div class="metric"><strong>{{ count }}</strong><span>{{ severity|capitalize }}</span></div>
      {% endfor %}
    </div>
    <h2>Constats de sécurité</h2>
    {% for finding in report.get('findings', []) %}
      <article class="finding">
        <h3>{{ finding.get('rule', 'Règle inconnue') }} <span class="tag">{{ finding.get('severity', 'non précisée') }}</span></h3>
        <p><strong>Emplacement :</strong> <code>{{ finding.get('file', '-') }}{% if finding.get('line') %}:{{ finding.get('line') }}{% endif %}</code></p>
        <p>{{ finding.get('message', '-') }}</p>
        <p><strong>Correction recommandée :</strong> {{ finding.get('fix', '-') }}</p>
      </article>
    {% else %}
      <section class="panel empty"><h2>Aucun constat détecté</h2><p class="muted">Cette analyse ne contient aucune vulnérabilité signalée.</p></section>
    {% endfor %}
  {% else %}
    <div class="grid">
      <div class="metric"><strong>{{ scans|length }}</strong><span>Analyses enregistrées</span></div>
      <div class="metric"><strong>{{ total_findings }}</strong><span>Constats dans les 20 dernières analyses</span></div>
      <div class="metric"><strong>{{ high_risk }}</strong><span>Analyses avec risque critique ou élevé</span></div>
    </div>
    <h2>Historique des analyses</h2>
    {% if scans %}
      <div class="table-wrap">
        <table>
          <thead><tr><th>Date</th><th>Cible</th><th>Risque</th><th>Constats</th><th>Rapport</th></tr></thead>
          <tbody>
          {% for scan in scans %}
            <tr>
              <td>{{ scan.generated_at or '-' }}</td>
              <td><code>{{ scan.target or '-' }}</code></td>
              <td><span class="tag">{{ scan.risk_level }}</span></td>
              <td>{{ scan.total_findings }}</td>
              <td><a href="{{ url_for('scan_detail', scan_id=scan.id) }}">Consulter →</a></td>
            </tr>
          {% endfor %}
          </tbody>
        </table>
      </div>
    {% else %}
      <section class="panel empty">
        <h2>Aucune analyse enregistrée</h2>
        <p class="muted">Lancez votre première analyse avec la commande SecuScan. Son rapport apparaîtra ici.</p>
      </section>
    {% endif %}
  {% endif %}
  <p class="muted" style="margin-top:28px;font-size:12px">SecuScan · Les rapports restent sur cet ordinateur.</p>
</main>
</body>
</html>
"""


def create_app(history_dir: Optional[Path] = None) -> Flask:
    """Crée l'application Flask en lecture seule."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = None
    app.config["JSON_AS_ASCII"] = False
    directory = Path(history_dir or default_history_dir()).expanduser()

    @app.get("/")
    def dashboard():
        scans = list_history(directory)[:20]
        total_findings = sum(scan["total_findings"] for scan in scans)
        high_risk = sum(
            scan["risk_level"] in {"critique", "haute"} for scan in scans
        )
        return render_template_string(
            DASHBOARD_TEMPLATE,
            title="Tableau de bord",
            scans=scans,
            total_findings=total_findings,
            high_risk=high_risk,
            report=None,
        )

    @app.get("/scan/<scan_id>")
    def scan_detail(scan_id: str):
        try:
            report = load_history(scan_id, directory)
        except (OSError, ValueError):
            abort(404)
        return render_template_string(
            DASHBOARD_TEMPLATE,
            title="Détail de l'analyse",
            report=report,
            summary=report.get("summary", {}),
            scan_id=scan_id,
        )

    return app


def run_web_server(history_dir: Optional[Path] = None, port: int = 5000) -> None:
    """Démarre le tableau de bord uniquement sur l'interface locale."""
    app = create_app(history_dir)
    app.run(host="127.0.0.1", port=port, debug=False)
