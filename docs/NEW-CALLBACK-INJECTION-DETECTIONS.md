# Two new execution-route detections — 2026-10-14

Objective: add at least two previously uncovered injection/execution-redirection mechanisms without changing existing detection rules.

## Coverage audit

Reviewed scanner source and the relevant injection, thread/mapping, JVM, fileless and validation documentation. Existing AdvancedDetections reads IMAGE_DIRECTORY_ENTRY_IMPORT for normal imports; DllForensics and ImageCodeEvidence compare executable code/export patches. Existing JNI dispatch review is specific to JVM tables. No pre-existing source parser for IMAGE_DIRECTORY_ENTRY_TLS/AddressOfCallBacks or IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT was found. The new checks inspect data pointer routes rather than expanding these old checks.

## Added methods

1. **TLS callback redirection:** read the owning x64 image's TLS directory and bounded null-terminated callback array. A callback outside the owning image that points to committed executable MEM_PRIVATE memory produces a Suspicious review finding. The TLS directory, slot value and destination mapping are reread. This can expose a registered callback route before it runs or after its setup; it cannot establish that the callback executed or who registered it.
2. **Delay-load import redirection:** parse RVA-based delay-import descriptors and their import-name/address tables separately from the normal IAT. A stable delay-import slot pointing outside its owner into committed executable MEM_PRIVATE memory produces a Suspicious review finding. Unresolved loader thunks within the owner are excluded. Descriptors and identifier slots are reread and the import-name table must terminate before findings are emitted. This observes redirected call routes, not their execution history.

Implemented independently in `src/scanner/CallbackRouteChecks.cpp`, exposed by `CallbackRouteChecks.hpp`, and integrated through one additional MemoryScanner call. CMake includes it in both GUI and ScanProcess builds. Earlier pending project changes were preserved; existing detector thresholds and implementations were not modified by this addition.

Reference: [Microsoft PE/COFF format — TLS and delay-load import structures](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

## Evidence and limitations

Findings contain method name, owning image path/base, descriptor or callback index, pointer-slot address and destination. They use no cheat names, artifact filenames, network ports or Sysmon dependency. These are integrity observations for analyst review; legitimate native instrumentation may use private executable destinations. Disk files are not treated as trusted/attested baselines.

Scope: loaded modules from the selected process, x64 PE, up to 256 modules/three seconds, 30 ms scheduling budget per module, 64 TLS callbacks, 64 delay descriptors and 256 imports per descriptor. Individual OS calls may exceed a scheduling deadline. Unsupported/malformed/unreadable metadata and limits are reported as coverage gaps.

Image-backed redirections, changed code within the owner, erased/absent metadata, completed-and-removed routes, direct APC/thread-context manipulation, and arbitrary VEH/thread-pool registrations are not covered by these two new rules. Old independent checks retain their existing scope. No complete generic injection attribution or specific remote client's detection is claimed.

## Verification

CallbackRouteTests passed 21 checks: inert TLS and delay-import positives, combined positives, path/address/severity evidence, ordinary in-image callbacks and unresolved thunks, non-executable destinations, cancellation, null callback list, VA-based unsupported descriptors, invalid name RVAs, truncation, oversized/out-of-image directories, unterminated callback/import tables, and unsupported pointer-width metadata. A real self-process module enumeration ran with no findings and retained collector notes. The crafted allocation contents were never executed.

ContextTests and all 66 InjectionTests passed after integration. GUI Root.exe and ScanProcess.exe build using Visual Studio 2026/MSVC x64. The release copy is verified against the built executable. Live Minecraft attack validation and representative overlay/profiler false-positive measurement remain outstanding; these test results establish parser/collector behavior within the stated scope.
