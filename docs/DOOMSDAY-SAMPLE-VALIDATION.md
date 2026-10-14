# Supplied Doomsday sample and live validation

Sample: `vek2ne81loh.jar`, supplied by the user as Doomsday. SHA-256: `BDCB9BD162125D9831878E8494046DFC9411A7625E4CA1772BA91B0F87AAAE09`.

Static inspection found `Main-Class: net.java.n`, a custom ClassLoader referencing defineClass and encoded resources, and `Premain-Class: net.java.f`. These capabilities alone do not prove injection. No sample code was launched. An exact archive hash rule now identifies this supplied artifact when an archive is discovered by the existing scanner. Renaming the archive does not affect that rule; modifying it does. This does not expand archive discovery to closed or memory-only archives.

Report 12883468 contained `doomsdayclient` in its informational memory strings, not a named finding. The final generic-string filtering step discarded the existing match. The scanner now retains that exact rule's address-bearing observations as Suspicious/review with explicit limitations. It does not promote file paths, arbitrary substrings in detection labels or addressless observations into injection verdicts.

MSVC Release build, ContextTests and ModTests passed. Static scanning of a renamed copy of the exact sample produces the SHA-256 review finding. The user authorized a live test against Minecraft PID 11784, which completed successfully and produced three raw Doomsday-related memory-marker entries, grouped in the HTML report as one finding with 100 matches. Report: `build-ninja/doomsday-live.html`. The same scanner engine ran locally via ScanProcess without session upload. The initial diagnostic runner lacked embedded report resources; this was fixed before the successful run.

This verifies a client-related text review finding in the running session, not a behavioral proof of injection. The exact sample archive was not recovered from the live game by this scan. No general decryption, loaded-class integrity check or new injection-mechanism detector was added. The original stack-string finding cannot independently identify Doomsday. Updated release executable copied and hash-verified at `release/Root.exe`.

## Subsequent controlled injection test: native code

The user restarted Minecraft as PID 1920 and confirmed it was clean. The initial full scan produced zero findings (`build-ninja/doomsday-clean-1920.html`). A read-only polling observer captured the process birth time, initial module inventory and initial thread identities. After the user injected, it recorded new thread 19288 starting at `0x21f8b54ac58`; that thread ended before the post-injection inspection. This start address was outside the captured module inventory. Other new threads started inside ucrtbase and are not treated as injection evidence.

Subsequent memory inspection found the original start address still in committed executable MEM_PRIVATE memory allocated at `0x21f8b530000`. The allocation prefix had code rather than PE headers. The native loader rule now recognizes 256 bytes at the recorded relative start offset together with 64 bytes at the allocation base. Both sequences must match twice; the executable page's allocation, state, type and protection are rechecked. Data-only copies, changed bytes, wrong offsets and freed memory are rejected. The rule runs within the normal memory walk with chunk overlap and does not rely on the Doomsday text marker.

The rebuilt scanner found this native loader fingerprint in the live injected session (`build-ninja/doomsday-native-1920.html`). NativeLoaderTests passed seven checks using inert allocations; ContextTests and ScannerTests passed. The polling observer was stopped after evidence collection. The updated release was rebuilt and copied to `release/Root.exe`.

Limits: this is native-code evidence from the controlled sample, classified as Suspicious/review. It does not establish the external writer in an arbitrary subsequent scan. Shared native loader implementations may appear in other software, and changed versions may not match. The clean scan preceded the new fingerprint implementation; it is not a full regression run of the new rule against every clean runtime. The thread timeline is experimental corroboration, not an always-on event sensor integrated into the product. No universal injection detection is claimed.

## User-supplied three-state validation

Reports inspected on 2026-10-11:

| User-labeled state | Report | PID | Native loader fingerprint | Text-marker matches | Other findings |
| --- | --- | --- | --- | --- | --- |
| Injected | 13878156 | 1920 | Present at 0x21f8b54ac58 | 94 | Stack-string heuristic |
| Self-destructed | 13922984 | 1920 | Present at the same address | 90 | None |
| No cheat | 14013562 | 20420 | Absent | 0 | None |

The injected and self-destructed reports have the same process creation time. The native fingerprint remains in executable private memory after user-reported self-destruction; it therefore detects retained native code, not whether cheat features are currently enabled. The clean report is from a restarted process and contains zero findings, providing a clean-session negative result for the implemented rule. This limited three-report validation does not establish absence of false positives across other loaders or machines. Missing Sysmon telemetry and bounded/unavailable coverage remain noted in all three reports. Original reports were not modified.
