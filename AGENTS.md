# cdescan project guidance

Preserve scan scope, resume checkpoints, evidence integrity, and backend-specific options. Do not run live scans while updating packaging or documentation; retain upstream stylesheet notices.

Apply the Brokendata Project Build conventions when relevant. Keep the README
friendly and user-facing; see [development guidance](docs/development.md) for
packaging, tests, and release details. Do not change unrelated companion tools.
Use synthetic fixtures and preserve source data. Do not infer permission to
publish, upload findings, or run live assessments from a documentation change.

Checks: `python -B -m unittest discover -s tests -v`; installed CLI help/version and dry-run checks.
