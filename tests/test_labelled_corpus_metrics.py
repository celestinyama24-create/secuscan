from pathlib import Path
import runpy

evaluate_rule_groups = runpy.run_path(
    str(Path(__file__).with_name("evaluate_labelled_corpus.py"))
)["evaluate_rule_groups"]


def test_rule_metric_accepts_any_rule_in_an_expected_alternative_group():
    result = evaluate_rule_groups(
        {"sql.py": [["SQLI-001", "SQLI-002"]]},
        {"sql.py": {"SQLI-001"}},
    )

    assert result["true_positive"] == 1
    assert result["false_negative"] == 0
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["matched_rule_groups"] == {"sql.py": [["SQLI-001"]]}
    assert result["missed_rule_groups"] == {"sql.py": []}


def test_rule_metric_counts_missing_groups_and_unexpected_rules():
    result = evaluate_rule_groups(
        {"sql.py": [["SQLI-001", "SQLI-002"], ["SQLI-003"]]},
        {"sql.py": {"SQLI-001", "XSS-001"}},
    )

    assert result["true_positive"] == 1
    assert result["false_negative"] == 1
    assert result["false_positive"] == {"XSS-001": 1}
