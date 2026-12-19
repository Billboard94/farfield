# Farfield — confirmed findings detail (medium and above)

- **Run:** `run-1` · **Profile:** `deep` · **Mode:** full
- **Source ref:** `22eca10793d81f883a205c93c16199de55b4db59` (v0.1.3), worktree clean except untracked `AUDIT.md` (a prior external audit artifact, not source)

## Result

**There are no confirmed `medium`, `high`, or `critical` records.**

All seven `confirmed` records in `findings.json` carry `overall_severity: low` after independent Phase-5 verification (likelihood/impact components may be medium, but overall severity is low and never exceeds demonstrated impact). This medium-and-above detail file therefore has no records to reproduce.

The complete confirmed set — seven low findings, each with repository source location, lower-trust principal, target-native bounded reproduction, conditions, actual result, impact, priority rationale, and smallest source fix — is in `REPORT.md` under **Confirmed findings**.

The 23 `needs_validation` records are **not** confirmed vulnerabilities. They are listed, without severity, in `NEEDS-VALIDATION.md`.

## Post-verification note (2026-12-18)

The independent re-verification (`AUDIT-VERIFICATION.md`) adjudicates several Medium-level
issues that this run either left as `needs_validation` or missed: NV6 / AUDIT.md M1
(execution-confirmed Medium), NV23 / M9 (measured Medium), NV3 / M3 and NV5 / M4
(deployment-conditional Medium), NV9 / M13 (Medium with the eBPF daemon only), AUDIT.md
M12 (execution-confirmed Medium, missed by this run), and NEW-1 (`execve` cache staleness,
Medium). `findings.json` has been updated accordingly and now carries four confirmed `medium` records: `engine/mod.rs/worst_identity/unsigned-member-not-downgraded` (executed, X6), `src/enforce/plan.rs:dest-match-cost-unbounded` (measured, X10), `app.rs/release-unblock-dest-false-success` (executed, X12) and `collector/known-cache-no-execve-invalidation` (source). Their reproductions are in the records; the experiments are described in `AUDIT-VERIFICATION.md` §7. The "no confirmed medium" result above describes the original run.
