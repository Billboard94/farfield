# Farfield — confirmed findings detail (medium and above)

- **Run:** `run-1` · **Profile:** `deep` · **Mode:** full
- **Source ref:** `22eca10793d81f883a205c93c16199de55b4db59` (v0.1.3), worktree clean except untracked `AUDIT.md` (a prior external audit artifact, not source)

## Result

**There are no confirmed `medium`, `high`, or `critical` records.**

All seven `confirmed` records in `findings.json` carry `overall_severity: low` after independent Phase-5 verification (likelihood/impact components may be medium, but overall severity is low and never exceeds demonstrated impact). This medium-and-above detail file therefore has no records to reproduce.

The complete confirmed set — seven low findings, each with repository source location, lower-trust principal, target-native bounded reproduction, conditions, actual result, impact, priority rationale, and smallest source fix — is in `REPORT.md` under **Confirmed findings**.

The 23 `needs_validation` records are **not** confirmed vulnerabilities. They are listed, without severity, in `NEEDS-VALIDATION.md`.