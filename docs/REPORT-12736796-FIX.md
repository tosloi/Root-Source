# Report 12736796 — launcher's Java handle

The supplied report contains one Suspicious finding: `External executable holds verified Java write access (review)`. Its source is Modrinth App. The handle target PID/lifetime and write-capable access were validated, but no memory write or injection was established by that observation. TLS/delay-import checks produced no findings in this report.

Corrected `RecordValidatedJavaWriter` to retain validated access as deduplicated context instead of a finding. This applies to every executable, including unknown names; there is no Modrinth path/name allowlist. Existing independently correlated stager, thread and memory evidence is unchanged. Recent unsigned executable review is unchanged.

Regression fixture reproduces the report's source/target lifetime values and verifies zero findings with retained context. A second unknown executable receives the same treatment. Existing validation rejects wrong targets, recycled lifetimes and insufficient rights; duplicate context is suppressed. ContextTests, CallbackRouteTests and InjectionTests are required after rebuild.

Reverified on 2026-10-14: the scanner build is current; ContextTests, CallbackRouteTests (34 checks), InjectionTests (66 checks), JvmLaunchInputTests (50 checks), LocalArchiveReadTests and ModTests passed. The local archive symbolic-link fixture was skipped because creation privilege was unavailable. Copied the verified build to `release/Root.exe` and confirmed its SHA-256 matches `build-ninja/Root.exe`. The supplied historical HTML report is unchanged; a new scan is needed to observe the corrected reporting behavior on the user's running Minecraft session.
