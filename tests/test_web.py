"""Tests du tableau de bord web local SecuScan."""
import csv
import io

import pytest

from secuscan.history import save_report
from secuscan.web import create_app


def sample_report(message="Injection SQL détectée"):
    return {
        "schema_version": "1.0",
        "tool": "secuscan",
        "version": "0.1.0",
        "target": "/projets/demo",
        "generated_at": "2026-12-22T10:00:00+00:00",
        "summary": {
            "total_findings": 1,
            "by_severity": {
                "critique": 1, "haute": 0, "moyenne": 0, "faible": 0, "info": 0
            },
            "risk_level": "critique",
        },
        "findings": [{
            "file": "app.py",
            "line": 12,
            "rule": "SQLI-001",
            "severity": "critique",
            "message": message,
            "fix": "Utiliser une requête paramétrée.",
        }],
    }


def test_dashboard_shows_empty_history(tmp_path):
    client = create_app(tmp_path).test_client()
    response = client.get("/?lang=fr")
    assert response.status_code == 200
    assert "Aucune analyse enregistrée" in response.get_data(as_text=True)


def test_dashboard_lists_saved_scan_and_detail(tmp_path):
    scan_id = save_report(sample_report(), tmp_path)
    client = create_app(tmp_path).test_client()

    response = client.get("/?lang=fr")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Analyses correspondant aux filtres" in page
    assert "SQLI-001" not in page
    assert scan_id in page

    detail = client.get(f"/scan/{scan_id}?lang=fr")
    detail_page = detail.get_data(as_text=True)
    assert detail.status_code == 200
    assert "Injection SQL détectée" in detail_page
    assert "Utiliser une requête paramétrée." in detail_page


def test_dashboard_defaults_to_english_and_switches_language(tmp_path):
    client = create_app(tmp_path).test_client()

    english = client.get("/")
    english_page = english.get_data(as_text=True)
    assert english.status_code == 200
    assert "Scan history" in english_page
    assert "No scans recorded" in english_page
    assert 'href="/?lang=fr"' in english_page

    french = client.get("/?lang=fr")
    french_page = french.get_data(as_text=True)
    assert "Historique des analyses" in french_page
    assert "Aucune analyse enregistrée" in french_page


def test_dashboard_detail_uses_report_language_and_allows_override(tmp_path):
    report = sample_report()
    report["language"] = "fr"
    scan_id = save_report(report, tmp_path)
    client = create_app(tmp_path).test_client()

    french = client.get(f"/scan/{scan_id}")
    french_page = french.get_data(as_text=True)
    assert 'lang="fr"' in french_page
    assert "Emplacement" in french_page

    english = client.get(f"/scan/{scan_id}?lang=en")
    page = english.get_data(as_text=True)
    assert "Scan details" in page
    assert "Recommended remediation" in page

def test_dashboard_escapes_untrusted_report_content(tmp_path):
    scan_id = save_report(sample_report("<script>alert('x')</script>"), tmp_path)
    response = create_app(tmp_path).test_client().get(f"/scan/{scan_id}")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "<script>alert(" not in page
    assert "&lt;script&gt;" in page


def test_dashboard_returns_404_for_unknown_or_invalid_scan(tmp_path):
    client = create_app(tmp_path).test_client()
    assert client.get("/scan/not-found").status_code == 404
    assert client.get("/scan/../../etc/passwd").status_code == 404


def test_dashboard_supports_spanish_and_german(tmp_path):
    client = create_app(tmp_path).test_client()
    spanish = client.get("/?lang=es").get_data(as_text=True)
    german = client.get("/?lang=de").get_data(as_text=True)
    assert "Historial de análisis" in spanish
    assert "Idioma" in spanish
    assert "Scan-Verlauf" in german
    assert "Sprache" in german
    assert 'lang="es"' in spanish
    assert 'lang="de"' in german



def test_dashboard_filters_history_by_target_and_risk(tmp_path):
    critical = sample_report()
    critical["target"] = "/projects/alpha"
    save_report(critical, tmp_path)

    low = sample_report()
    low["target"] = "/projects/beta"
    low["summary"]["risk_level"] = "faible"
    low["summary"]["by_severity"] = {
        "critique": 0, "haute": 0, "moyenne": 0, "faible": 1, "info": 0
    }
    low["findings"][0]["severity"] = "faible"
    save_report(low, tmp_path)

    client = create_app(tmp_path).test_client()
    response = client.get("/?lang=fr&q=alpha")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "/projects/alpha" in page
    assert "/projects/beta" not in page
    assert "1 résultat(s)" in page
    assert "Analyses correspondant aux filtres" in page
    assert '<div class="metric"><strong>1</strong><span>Analyses correspondant aux filtres</span></div>' in page

    response = client.get("/?lang=fr&risk=faible")
    page = response.get_data(as_text=True)
    assert "/projects/beta" in page
    assert '<div class="metric"><strong>1</strong><span>Analyses correspondant aux filtres</span></div>' in page
    assert '<div class="metric"><strong>0</strong><span>Analyses avec risque critique ou élevé</span></div>' in page
    assert "/projects/alpha" not in page

    response = client.get("/?lang=fr&q=beta&risk=critique")
    page = response.get_data(as_text=True)
    assert "0 résultat(s)" in page
    assert "Aucune analyse ne correspond à ces filtres." in page
    assert "/projects/beta" not in page


def test_dashboard_filter_controls_are_translated(tmp_path):
    client = create_app(tmp_path).test_client()
    for language, expected in (
        ("en", "Search target"),
        ("fr", "Rechercher une cible"),
        ("es", "Buscar objetivo"),
        ("de", "Ziel suchen"),
    ):
        page = client.get(f"/?lang={language}").get_data(as_text=True)
        assert expected in page



def test_dashboard_paginates_all_history_and_preserves_filters(tmp_path):
    from datetime import timedelta
    from datetime import datetime, timezone

    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    for index in range(25):
        report = sample_report()
        report["target"] = f"/projects/project-{index:02d}"
        report["generated_at"] = (base + timedelta(minutes=index)).isoformat()
        save_report(report, tmp_path)

    client = create_app(tmp_path).test_client()
    first = client.get("/?lang=fr")
    first_page = first.get_data(as_text=True)
    assert first.status_code == 200
    assert "Page 1 sur 2 · 25 analyses" in first_page
    assert "/projects/project-24" in first_page
    assert "/projects/project-05" in first_page
    assert "/projects/project-04" not in first_page
    assert '<span class="page-link" aria-disabled="true">Précédent</span>' in first_page
    assert 'href="#"' not in first_page
    assert 'href="/?lang=fr&amp;page=2"' in first_page

    second = client.get("/?lang=fr&page=2")
    second_page = second.get_data(as_text=True)
    assert "Page 2 sur 2 · 25 analyses" in second_page
    assert "/projects/project-04" in second_page
    assert "/projects/project-00" in second_page
    assert "/projects/project-05" not in second_page
    assert '<span class="page-link" aria-disabled="true">Suivant</span>' in second_page
    assert 'href="#"' not in second_page

    filtered = client.get("/?lang=fr&q=project&risk=critique&page=2")
    filtered_page = filtered.get_data(as_text=True)
    assert "Page 2 sur 2 · 25 analyses" in filtered_page
    filtered_table = filtered_page.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
    assert "/projects/project-04" in filtered_table
    assert "/projects/project-24" not in filtered_table
    assert 'href="/?lang=fr&amp;q=project&amp;risk=critique&amp;page=1"' in filtered_page


def test_dashboard_pagination_handles_invalid_and_out_of_range_pages(tmp_path):
    for index in range(3):
        report = sample_report()
        report["target"] = f"/projects/{index}"
        save_report(report, tmp_path)

    client = create_app(tmp_path).test_client()
    invalid = client.get("/?page=not-a-number")
    assert invalid.status_code == 200
    assert "Page 1 of 1" in invalid.get_data(as_text=True)

    out_of_range = client.get("/?page=999")
    page = out_of_range.get_data(as_text=True)
    assert out_of_range.status_code == 200
    assert "Page 1 of 1" in page

def test_dashboard_returns_404_for_malformed_history_report(tmp_path):
    import json

    (tmp_path / "malformed.json").write_text(
        json.dumps({
            "tool": "secuscan",
            "summary": [],
            "findings": [],
        }),
        encoding="utf-8",
    )
    response = create_app(tmp_path).test_client().get("/scan/malformed")
    assert response.status_code == 404


def test_dashboard_shows_accessible_scan_trend_oldest_to_newest(tmp_path):
    from datetime import datetime, timedelta, timezone

    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    for index, finding_count in enumerate((3, 1, 5)):
        report = sample_report()
        report["target"] = f"/projects/trend-{index}"
        report["generated_at"] = (base + timedelta(days=index)).isoformat()
        report["summary"]["total_findings"] = finding_count
        report["summary"]["by_severity"] = {
            "critique": finding_count, "haute": 0, "moyenne": 0,
            "faible": 0, "info": 0,
        }
        report["findings"] = [
            dict(report["findings"][0]) for _ in range(finding_count)
        ]
        save_report(report, tmp_path)

    client = create_app(tmp_path).test_client()
    page = client.get("/?lang=fr").get_data(as_text=True)
    assert "Évolution des constats · 10 dernières analyses" in page
    assert page.index("/projects/trend-0") < page.index("/projects/trend-1") < page.index("/projects/trend-2")
    assert 'aria-label="5 Constats"' in page
    assert 'class="trend-progress" value="60"' in page
    assert 'class="trend-progress" value="20"' in page
    assert 'class="trend-progress" value="100"' in page
    assert 'style="width:' not in page


def test_dashboard_trend_is_limited_to_latest_ten_scans(tmp_path):
    from datetime import datetime, timedelta, timezone

    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    for index in range(12):
        report = sample_report()
        report["target"] = f"/projects/trend-{index:02d}"
        report["generated_at"] = (base + timedelta(days=index)).isoformat()
        save_report(report, tmp_path)

    page = create_app(tmp_path).test_client().get("/").get_data(as_text=True)
    trend = page.split('<section class="panel trend"', 1)[1].split("</section>", 1)[0]
    assert "/projects/trend-00" not in trend
    assert "/projects/trend-01" not in trend
    assert "/projects/trend-02" in trend
    assert "/projects/trend-11" in trend


def test_dashboard_has_premium_responsive_theme_controls(tmp_path):
    page = create_app(tmp_path).test_client().get("/").get_data(as_text=True)
    assert 'class="brand-lockup"' in page
    assert 'class="brand-mark"' in page
    assert 'id="theme-toggle"' in page
    assert ':root[data-theme="light"]' in page
    assert 'secuscan-theme' in page
    assert '@media (max-width:720px)' in page
    assert 'prefers-reduced-motion:reduce' in page


def test_dashboard_exports_filtered_history_as_formula_safe_csv(tmp_path):
    malicious = sample_report()
    malicious["target"] = '=HYPERLINK("https://example.test","open")'
    save_report(malicious, tmp_path)

    other = sample_report()
    other["target"] = "/projects/other"
    other["summary"]["risk_level"] = "faible"
    other["summary"]["by_severity"] = {
        "critique": 0, "haute": 0, "moyenne": 0, "faible": 1, "info": 0,
    }
    other["findings"][0]["severity"] = "faible"
    save_report(other, tmp_path)

    client = create_app(tmp_path).test_client()
    page = client.get("/?lang=fr&q=HYPERLINK").get_data(as_text=True)
    assert "Exporter en CSV" in page
    assert "/export.csv?lang=fr&amp;q=HYPERLINK" in page

    response = client.get("/export.csv?q=HYPERLINK")
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert response.headers["Content-Disposition"] == 'attachment; filename="secuscan-history.csv"'
    csv_text = response.get_data(as_text=True)
    assert "'=HYPERLINK(" in csv_text
    assert "/projects/other" not in csv_text
    assert "Scan ID,Date UTC,Target,Risk level,Findings" in csv_text


@pytest.mark.parametrize("target", [
    "=1+1",
    "+1+1",
    "-1+1",
    "@SUM(A1:A2)",
    "\t=1+1",
    "\r=1+1",
    "\n=1+1",
    "  =1+1",
    " \t=1+1",
    "\ufeff=1+1",
])
def test_dashboard_csv_neutralizes_formula_prefixes_after_whitespace(tmp_path, target):
    report = sample_report()
    report["target"] = target
    save_report(report, tmp_path)

    response = create_app(tmp_path).test_client().get("/export.csv")
    assert response.status_code == 200
    rows = list(csv.reader(io.StringIO(response.get_data(as_text=True).lstrip("\ufeff"))))
    assert rows[1][2] == "'" + target


def test_dashboard_sets_security_and_no_store_headers(tmp_path):
    scan_id = save_report(sample_report(), tmp_path)
    client = create_app(tmp_path).test_client()

    responses = (
        client.get("/"),
        client.get(f"/scan/{scan_id}"),
        client.get("/export.csv"),
    )
    for response in responses:
        assert response.status_code == 200
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert response.headers["Cache-Control"] == "no-store"
        csp = response.headers["Content-Security-Policy"]
        assert "default-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "'unsafe-inline'" not in csp
        if response.mimetype == "text/html":
            import re
            nonce = re.search(r"style-src 'nonce-([^']+)'", csp).group(1)
            assert f'<style nonce="{nonce}">' in response.get_data(as_text=True)
            assert f'<script nonce="{nonce}">' in response.get_data(as_text=True)
        assert response.headers["Permissions-Policy"] == (
            "camera=(), microphone=(), geolocation=()"
        )



def test_dashboard_rejects_untrusted_host_headers(tmp_path):
    client = create_app(tmp_path).test_client()

    rejected = client.get("/", headers={"Host": "evil.com"})
    accepted_localhost = client.get("/", headers={"Host": "localhost:5000"})
    accepted_loopback = client.get("/", headers={"Host": "127.0.0.1:5000"})

    assert rejected.status_code == 400
    assert accepted_localhost.status_code == 200
    assert accepted_loopback.status_code == 200


def test_dashboard_csv_declares_utf8_charset_only_once(tmp_path):
    response = create_app(tmp_path).test_client().get("/export.csv")

    assert response.status_code == 200
    assert response.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert response.headers["Content-Type"].count("charset=") == 1


@pytest.mark.parametrize("host", [
    "localhost:invalid",
    "localhost:99999",
    "localhost:",
    "localhost.",
    "evil@localhost",
    "localhost/path",
])
def test_dashboard_rejects_malformed_local_host_authorities(tmp_path, host):
    client = create_app(tmp_path).test_client()

    response = client.get("/", headers={"Host": host})

    assert response.status_code == 400
