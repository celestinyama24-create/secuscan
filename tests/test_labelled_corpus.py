from pathlib import Path

import pytest

from secuscan.scanner import scan_directory


CORPUS = Path(__file__).parent / "fixtures" / "labelled_corpus"


@pytest.mark.parametrize(
    ("case", "expected_rules"),
    [
        ("sql_injection.py", {"SQLI-001", "SQLI-002"}),
        ("reflected_xss.py", {"XSS-001", "XSS-003"}),
        ("ssrf.py", {"SSRF-001"}),
        ("command_injection.py", {"CMD-001", "CMD-002"}),
    ],
)
def test_labelled_vulnerable_cases_trigger_expected_rule(case, expected_rules):
    result = scan_directory(CORPUS / "vulnerable" / case)
    observed = {finding.rule for finding in result.findings}
    assert observed & expected_rules, (
        f"{case}: aucune règle attendue détectée; observées={sorted(observed)}"
    )


@pytest.mark.parametrize(
    "case",
    ["parameterized_sql.py", "fixed_remote_url.py", "plain_text_response.py"],
)
def test_labelled_clean_cases_produce_no_findings(case):
    result = scan_directory(CORPUS / "clean" / case)
    assert not result.findings, [
        (finding.rule, finding.file, finding.line, finding.message)
        for finding in result.findings
    ]
