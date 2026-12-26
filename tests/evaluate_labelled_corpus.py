"""Évalue le corpus labellisé et affiche les métriques de détection.

Les listes internes du manifeste représentent des alternatives : une seule règle
du groupe suffit à détecter la vulnérabilité illustrée.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from secuscan.scanner import scan_directory

ROOT = Path(__file__).parent
CORPUS = ROOT / "fixtures" / "labelled_corpus"
MANIFEST = CORPUS / "manifest.json"


def ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def evaluate_rule_groups(expected_by_file: dict, observed_by_file: dict, clean_observed: dict | None = None) -> dict:
    """Mesure les groupes de règles attendus, sans compter les alternatives comme des FN."""
    true_positive = false_negative = 0
    false_positive: Counter[str] = Counter()
    matched_by_file: dict[str, list[list[str]]] = {}
    missing_by_file: dict[str, list[list[str]]] = {}

    for filename, groups in expected_by_file.items():
        observed = set(observed_by_file.get(filename, set()))
        normalized_groups = [set(group) for group in groups]
        matched = [sorted(group & observed) for group in normalized_groups if group & observed]
        missing = [sorted(group) for group in normalized_groups if not group & observed]
        true_positive += len(matched)
        false_negative += len(missing)
        matched_by_file[filename] = matched
        missing_by_file[filename] = missing
        allowed = set().union(*normalized_groups) if normalized_groups else set()
        false_positive.update(observed - allowed)

    for observed in (clean_observed or {}).values():
        false_positive.update(set(observed))

    precision = ratio(true_positive, true_positive + sum(false_positive.values()))
    recall = ratio(true_positive, true_positive + false_negative)
    return {
        "true_positive": true_positive,
        "false_positive": dict(sorted(false_positive.items())),
        "false_negative": false_negative,
        "matched_rule_groups": matched_by_file,
        "missed_rule_groups": missing_by_file,
        "precision": precision,
        "recall": recall,
        "f1": ratio(2 * precision * recall, precision + recall),
    }


def evaluate() -> dict:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected = manifest["vulnerable"]
    clean = manifest["clean"]
    observed_vulnerable: dict[str, set[str]] = {}
    observed_clean: dict[str, set[str]] = {}

    file_tp = file_fp = file_fn = file_tn = 0
    for filename in expected:
        findings = scan_directory(CORPUS / "vulnerable" / filename).findings
        observed = {finding.rule for finding in findings}
        observed_vulnerable[filename] = observed
        if observed:
            file_tp += 1
        else:
            file_fn += 1

    for filename in clean:
        findings = scan_directory(CORPUS / "clean" / filename).findings
        observed = {finding.rule for finding in findings}
        observed_clean[filename] = observed
        if observed:
            file_fp += 1
        else:
            file_tn += 1

    file_precision = ratio(file_tp, file_tp + file_fp)
    file_recall = ratio(file_tp, file_tp + file_fn)
    return {
        "corpus": {
            "vulnerable_cases": len(expected),
            "clean_cases": len(clean),
            "scope": "synthetic curated regression corpus; not an independent production benchmark",
        },
        "file_level": {
            "true_positive": file_tp,
            "false_positive": file_fp,
            "false_negative": file_fn,
            "true_negative": file_tn,
            "precision": file_precision,
            "recall": file_recall,
            "f1": ratio(2 * file_precision * file_recall, file_precision + file_recall),
        },
        "rule_level": evaluate_rule_groups(expected, observed_vulnerable, observed_clean),
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2, ensure_ascii=False))
