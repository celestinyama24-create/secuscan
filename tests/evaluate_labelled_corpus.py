"""Évalue le corpus labellisé et affiche les métriques de détection.

Exécution : python tests/evaluate_labelled_corpus.py
Les métriques sont calculées au niveau fichier et au niveau règle.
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


def evaluate() -> dict:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected = manifest["vulnerable"]
    clean = manifest["clean"]

    file_tp = file_fp = file_fn = file_tn = 0
    rule_tp: Counter[str] = Counter()
    rule_fp: Counter[str] = Counter()
    rule_fn: Counter[str] = Counter()

    for filename, expected_rules in expected.items():
        result = scan_directory(CORPUS / "vulnerable" / filename)
        observed = {finding.rule for finding in result.findings}
        expected_set = set(expected_rules)
        matched = observed & expected_set
        missing = expected_set - observed
        unexpected = observed - expected_set

        if matched:
            file_tp += 1
        else:
            file_fn += 1
        rule_tp.update(matched)
        rule_fn.update(missing)
        rule_fp.update(unexpected)

    for filename in clean:
        result = scan_directory(CORPUS / "clean" / filename)
        observed = {finding.rule for finding in result.findings}
        if observed:
            file_fp += 1
            rule_fp.update(observed)
        else:
            file_tn += 1

    file_precision = ratio(file_tp, file_tp + file_fp)
    file_recall = ratio(file_tp, file_tp + file_fn)
    rule_precision = ratio(sum(rule_tp.values()), sum(rule_tp.values()) + sum(rule_fp.values()))
    rule_recall = ratio(sum(rule_tp.values()), sum(rule_tp.values()) + sum(rule_fn.values()))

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
        "rule_level": {
            "true_positive": dict(sorted(rule_tp.items())),
            "false_positive": dict(sorted(rule_fp.items())),
            "false_negative": dict(sorted(rule_fn.items())),
            "precision": rule_precision,
            "recall": rule_recall,
            "f1": ratio(2 * rule_precision * rule_recall, rule_precision + rule_recall),
        },
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2, ensure_ascii=False))
