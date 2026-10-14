# Report 12084406 false-positive correction

The report contains 34 findings: 29 DLL naming findings, two loopback/IPC findings, one XML text finding and two Java loader-capability findings.

The native and peer naming rules searched entire paths for `bloom`, matching the Windows profile name `king of bloom`. Removed name-only DLL injection verdicts and peer name/port/path-derived injection verdicts. Exact socket observations remain context. The native name helper now strips directory components before matching; independent content and behavioral checks remain active.

XML keyword combinations can occur in API documentation, as in the Visual Studio XML file in this report. Both XML keyword-only verdict paths now record context without claiming execution or Java attribution. Static secondary-loading capability is likewise contextual for all archives, including Guava and Fabric; neither library is globally exempted from scanning.

Validation: MSVC x64 Release build passed. ContextTests passed with added Windows profile/path regression cases. ModTests passed from the project directory (the initial invocation from the outer directory failed because its fixture path was wrong). Re-inspection of the exact Guava 32.1.2-jre and Fabric Loader 0.19.3 archives from this report produced no findings, retaining their loader references as notes. Output is in `build-ninja/report-12084406-check.txt`. Updated executable copied and hash-verified at `release/Root.exe`; previous release backed up.

The original HTML report is preserved. A new full scan is needed to validate the complete live-session result; no live-game rescan was performed during this correction.
