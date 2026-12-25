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

## Reference scan coverage

The pinned PyGoat snapshot currently produces findings across SQL injection (`SQLI-002`),
reflected XSS (`XSS-003`), and unsafe template handling (`XSS-010`), alongside other
security categories. The reference workflow now explicitly requires both XSS rules to be
present. This is a regression guard against losing a known detection on this fixture; it is
not a claim that all XSS variants are detected.

The same Flask Microblog snapshot contains a redirect check that rejects a non-empty
`urlsplit(next_page).netloc`. This blocks ordinary absolute URLs with an external host,
but it does not validate the URL scheme. SecuScan retains `REDIR-001` for this pattern
rather than treating it as a proven false positive. The Flask snapshot also contains a
dynamic `os.system()` command construction in `app/cli.py`, which remains a candidate
command-injection vulnerability requiring deeper validation.

## Interpretation

- A reported finding requires manual source review and, where possible, a focused reproducer.
- A false positive is recorded only after the reported code path is shown to be safe.
- A missed vulnerability can only be assessed against an independently established expected
  result; absence of findings alone does not establish coverage.
- The benchmark workflow stores raw JSON reports and a rule-count summary as artifacts.

Run it with GitHub Actions using **Reference security scan** or **Public project benchmark**.
The workflows fail when SecuScan itself fails or a pinned expected rule is no longer detected;
they do not fail merely because findings are reported.
