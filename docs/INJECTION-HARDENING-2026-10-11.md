# Injection check hardening — 2026-10-11

Changes apply to the main source tree, not the historical `ONLY SOURCE` copy.

- Removed broad path-based suppression and cheat-string requirements from the unlisted-image review. Requires a completed loader inventory, an image mapping recheck, and committed executable pages. Non-executable resource mappings are not findings. Inventory discrepancies are Suspicious/review, not proof of unlinking or cheating.
- Image comparison distributes its bounded sample across the entire eligible code extent, including first and last pages. Stable small differences now receive a review finding. Differences are aggregated per module; a small change does not stop examination of later sampled pages. Confirmation reads count toward the global read budget.
- Writable executable sections remain unsuitable for a static clean baseline; they are now explicitly counted as uncovered. Unsupported baselines and failed reads produce incomplete-coverage notes.
- Process-access event collection now reports rendering failures, interrupted reads, cancellation and event/time limits rather than silently finishing.
- Attach endpoint presence is context, not a claim that an agent was attached.
- Every completed scan explains the remaining snapshot, existing-thread and memory-only Java coverage limits.

## Validation status

Regression cases added to ContextTests for path-independent unlisted executable image findings and negative resource/unstable observations. ImageCodeTests covers distributed sampling, tail inclusion, uniqueness, empty/singleton budgets, single-byte differences, and explicit writable-code exclusions.

Native x64 Release build succeeded using the newly installed Visual Studio 2026 (MSVC 19.51), Windows SDK 10.0.26100.0 and bundled CMake/Ninja. A fresh `build-ninja` directory reuses the dependency sources under `build/_deps`; the copied cache was not reused. The Visual Studio/MSBuild generator encountered a duplicate Path/PATH environment error, so the successful build uses Ninja from the Visual Studio developer environment.

All five freshly compiled regression suites passed: ContextTests, ImageCodeTests (21 checks), InjectionTests (55 checks), MappingTests (33 checks), and JournalProgressTests. The executable is copied to `release/Root.exe`, with the previous release preserved in `backups`. Build output is saved in `build-ninja/build.log`. Live validation should still include ordinary JVMs, overlays and profilers to measure review noise; no live game injection test was performed.

## Remaining limits

This is still a bounded user-mode snapshot scanner. No continuous sensor, JVM class-integrity baseline or general APC/thread-hijack detector was added. Metadata-free native code and memory-only Java changes can remain unclassified. Sampling leaves gaps; current disk bytes are not an attested baseline. Legitimate patching or concurrent module loads can produce review findings. Treat missing evidence as incomplete coverage, not certification that a process is clean.
