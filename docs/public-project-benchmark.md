# Public project benchmark

SecuScan's public-project benchmark scans pinned source snapshots from public repositories.
It is an exploratory static-analysis baseline: a finding is not automatically a confirmed
vulnerability, and an empty report is not proof that an application is secure.

## Pinned targets

| Framework | Repository | Commit | Scanned source |
|---|---|---|---|
| Flask | [miguelgrinberg/microblog](https://github.com/miguelgrinberg/microblog) | `a975ef64864354867c88e0ed3a17ba7d17dca752` | `app/` |
| Django | [CircleCI-Public/circleci-demo-python-django](https://github.com/CircleCI-Public/circleci-demo-python-django) | `2bbf84b270e6de0888ea7f551a749b938f6194ba` | `catalog/`, `locallibrary/` |

The benchmark deliberately scans application source directories rather than migrations,
tests, vendored files, or dependency packages. The exact commits are pinned so subsequent
runs are reproducible and do not silently change when upstream default branches move.

## Interpretation

- A reported finding requires manual source review and, where possible, a focused reproducer.
- A false positive is recorded only after the reported code path is shown to be safe.
- A missed vulnerability can only be assessed against an independently established expected
  result; absence of findings alone does not establish coverage.
- The benchmark workflow stores raw JSON reports and a rule-count summary as artifacts.

Run it with GitHub Actions using **Public project benchmark**. It does not fail merely because
findings are reported; it fails if SecuScan itself cannot complete a scan.
