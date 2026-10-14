# detect-scanner review for Root

Reviewed 2026-10-14. Source: `C:/Users/king of bloom/Desktop/detectac/detect-scanner`.
Compared with Root after commit `3223df0`. Static source review only: neither scanner nor an injector was executed for this review. This is a prioritized review of Minecraft/Java and selected global forensic checks, not an exhaustive audit of every detector. No detection code was imported or changed.

## Best additions

| Priority | Candidate | Source under detect/detections | Root value and required changes |
|---|---|---|---|
| 1 | JNI function-table integrity | atlas_trace/atlas/check_jni.cpp | Root has export detour and IAT checks, but no equivalent dedicated JNI dispatch-table inspection was found. Validate table identity, pointer width, readable coverage and executable destinations; record table/slot/destination and repeat the read. Handle JVM fast field accessors and legitimate instrumentation. An unexpected destination is review evidence, not automatically a cheat. |
| 2 | Structured JVM startup-agent inventory | client_checks/jvm_arg_scanner/c_jvm_arg_scanner.cpp | Parse the selected process command line for agent paths, debug options and boot-classpath changes; resolve and inspect the referenced files using Root's archive/file checks. Root already reads the target command line and scans agent marker strings, but these do not provide a structured startup-agent inventory. Treat debugger/attach settings as context. |
| 3 | Target-owned named kernel objects | atlas_trace/atlas/java_state.cpp; check_java.cpp | Inventory selected-process mutexes/events/sections and correlate specific, validated signatures with memory or module evidence. Preserve object type, exact name, owning process lifetime and read failures. The supplied substring list is too broad for confirmed detections. |
| 4 | JVM metadata and native-reference investigation | atlas_trace/atlas/check_jniids.cpp; java_state.cpp; check_java.cpp | Useful research direction for evidence left after native JNI access. Requires verified HotSpot layouts, class ownership and clean comparisons. Do not ship the supplied critical verdict for a game-class reference cycle. |
| 5 | Defender detection history | windows_defender/c_defender_history.cpp | Add bounded event-1116 collection with record ID, threat identity, resource and timestamp, then correlate with known files or process evidence. A historical security-product finding does not establish injection into the current Minecraft session. |
| 6 | Execution-history enrichment | executed_files_detection/c_executed_files_detection.cpp; deleted_bam_keys/ | Root already reads BAM. Add reliable file identity, signer information and independent execution/deletion timeline evidence where available. An unsigned executable or a missing registry entry is not a cheat verdict. |
| 7 | SRUM activity context | pe_injection_2/c_pe_injection_2.cpp | Despite the detector's name, its final rule identifies network-usage records for selected executable basenames. Useful as optional historical context; it does not inspect an injected PE or prove a memory write. Avoid importing its raw-volume extraction and cleanup machinery without a separate review. |

## Minecraft findings that should not be copied unchanged

- **Doomsday self-destruct claim:** `check_java.cpp:41` accepts class-name prefixes such as `net/minecraft_`; `verdict.cpp:49` translates that into a Doomsday injected-and-self-destructed statement. Neither condition proves self-destruction or a particular client. `ScanMetaspaceClassNames` scans writable private memory for symbol-shaped data; it is not an authoritative traversal of loaded classes. Root should validate candidates against actual class metadata and sample evidence, then describe the observation accurately.
- **JNI static-field handles:** `check_jniids.cpp:245` onward guesses a class vtable, resolves names and looks for a pointer cycle between a candidate class and other memory. Any qualifying game-like class yields `JNI_STATIC_FIELD_HANDLE` at critical severity. It does not establish a malicious caller, field identity or injection time. Its class-layout guesses and up-to-1.5-GiB snapshot also need compatibility and cost controls.
- **JVMTI garbage collection:** `check_java.cpp:217` treats `JvmtiEnv ForceGarbageCollection` as critical. Record the reported GC cause as instrumentation context, not cheat identity. Its performance-data path is constructed using the scanner's current user/temp directory; target identity and file freshness need validation.
- **Unbacked threads:** `check_threads.cpp:89` onward marks a nonzero thread start outside the module inventory critical without requiring a valid committed executable page or applying a code-cache exclusion there. Root's bounded mapping observations and process-lifetime-aware event correlation are better foundations. This is a live snapshot and does not recover a thread that already exited.
- **Headerless native memory:** `check_memory.cpp:314` can call a region a stripped manual map from two DLL names plus three API names. `ORPHAN_EXEC_ALLOC` uses memory-content/pointer heuristics. Neither is structural proof of injection. Root should combine allocation layout, actual execution evidence and independently observed provenance.
- **JIT exclusion:** `check_memory.cpp:39` uses allocation size and JVM-pointer density to identify code cache. This is a heuristic, not validated JVM ownership. Do not use it as an unconditional clean verdict.
- **Small JVM patches:** `check_hooks.cpp:190` calls any eligible unexplained core-code mismatch of at most 4096 bytes critical. Preserve Root's review severity, relocation handling, repeated reads and coverage reporting. The source replaces unreadable chunks with disk bytes, obscuring scan gaps.
- **Correlation:** `correlate.cpp` promotes a suspect with two corroboration points. One artifact rule or one thread can add two points alone; this does not ensure independent evidence. Root should deduplicate evidence by origin and require genuinely distinct observations.
- **Trust and unloaded modules:** trust can be granted by directory/name; unknown unloaded modules become critical when their name looks random. Paths and random filenames are insufficient grounds for either trust or guilt. `check_unloaded.cpp` also reads target memory using pointers obtained from the scanner's own ntdll without explicitly rebasing them to the remote module.

## Global checks: useful evidence versus misleading labels

- `injected_dll/c_opensavemidlmru.cpp:41` reads the common file-dialog DLL history and labels entries **Previously Injected Dll**. It contains no target-process association or execution evidence. If added, call it DLL file-dialog history and retain only as context.
- `prefetch_injection_detection/c_prefetch_injection.cpp` is centered on `CITIZENFX.INI`, making this particular rule FiveM-oriented. A new Minecraft rule would need its own validated correlation; do not rename this one and assume equivalent meaning.
- `dll_hijacking_detection/c_dllhijackcheck.cpp` flags a file's presence and a COM registration path. A useful implementation would collect file identity, signer and evidence that the relevant process loaded it. Presence alone does not prove Minecraft injection.
- Defender history, service terminations, cleared logs, disabled prefetch and journal anomalies should retain their source and timestamps. These may explain incomplete coverage or support a timeline; they must not turn unrelated system administration into confirmed cheating.
- Browser, account, VPN and other-game modules offer little direct evidence for this Minecraft injection problem. They are not prioritized for Root.

## Existing Root overlap

Root already implements mapped/unlisted image review (`MappingChecks.cpp`), native payload fingerprints (`NativeLoaderEvidence.hpp`), module/export/IAT and image-code checks (`DllForensics.cpp`, `AdvancedDetections.cpp`, `ImageCodeEvidence.hpp`), runtime JAR inspection (`RuntimeJars.hpp`, `ModScanner.cpp`), BAM/USN history and remote-thread observations. `InjectionChainChecks.cpp` already anchors historical Sysmon evidence to target image, process GUID and creation time; a thread need not remain alive for that check. Its coverage still depends on existing telemetry.

Root also retains some broad verdict wording in other paths, including JVM attachment artifacts and some native/JNI indicators. These deserve calibration alongside new work; adding more categorical heuristic rules would compound the earlier false positives.

## Incomplete or misleading functionality in the reviewed source

- `c_atlas_trace.cpp` opens only `pids[0]`, despite discovering multiple candidates. Integrate checks into Root's selected process rather than importing that selection behavior.
- `customstrings/JAVAW/c_custom_javaw.cpp` is ordinary ASCII/UTF-16 string matching over javaw memory, not a new generic injection mechanism. Its chunk-local string buffers can miss split matches; Root already has split-boundary regression coverage.
- `check_java.cpp` computes unaccounted classes and instrumentation names but does not emit a finding from those lists. The capability-block result is discarded and the dispatch-table reference loop does not emit findings either. Their presence in the source is not proof of working detections.
- `JvmArgScanner::inspect_environment_overrides` calls `GetEnvironmentVariableW` in the scanner process. That cannot establish the environment inherited by a separately launched Minecraft process. Collect target-specific data or clearly mark the scope.
- Many ATLAS findings omit the address, table entry or path despite having that information available. Root should preserve enough evidence to reproduce and review each observation.

## Proposed implementation order

1. JNI-table observations with strict identification, evidence output, repeat reads and clean fixtures for multiple supported JVM versions.
2. Structured target startup-agent inventory plus file inspection and target-owned named-object inventory.
3. Bounded Defender history and BAM enrichment, correlated without overstating execution or injection.
4. Experimental metadata/JNI-reference checks behind review-only output until clean, injected and self-destructed sessions establish reliability.

For Doomsday specifically, keep the existing archive-to-live native-byte match as sample-specific evidence. The reviewed source does not solve the absent historical writer/thread telemetry problem. Validate every proposed generic rule against clean vanilla/modded Minecraft, launchers, overlays and legitimate diagnostic tooling before raising its severity.
