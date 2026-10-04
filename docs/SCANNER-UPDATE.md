# Scanner correctness and report update

- User supplied 1,302 quoted entries; 997 distinct rules remain after ASCII case-only deduplication. PowerShell escaped dollar signs in lambda names were decoded as literal dollars. No pasted code was executed.
- Rules are compiled from `src/scanner/UserSignatures.hpp`. User-provided string matches are warnings for review because the list includes ordinary method names and legitimate library names.
- Additional class-signature rules reference [MeteorClient](https://github.com/MeteorDevelopment/meteor-client/blob/master/src/main/java/meteordevelopment/meteorclient/MeteorClient.java) and [WurstClient](https://github.com/Wurst-Imperium/Wurst7/blob/master/src/main/java/net/wurstclient/WurstClient.java). These indicate matching class-name text, not proof that cheating occurred.
- Reads include committed readable private, mapped and image memory. Adjacent readable spans are joined. Failed large reads are retried page-by-page, partial reads are retained, and inaccessible-byte totals are reported.
- Signatures span read boundaries, support supplied UTF-8 and UTF-16LE representations, and record actual match offsets. Overlap is excluded from repeated counts. Stored addresses are capped while occurrence counts continue.
- Removed the generic mixin-file heuristic. Stopped/missing services are check notes instead of cheat detections. JVM command-line checks no longer concatenate unrelated environment variables; unsupported 32-bit layouts are noted as unavailable.
- Counters are computed after all checks. Cancelled/empty/exited-target scans report failure. Signature counts, memory coverage and checker notes are included in local reports and upload payloads.
- Bounded worker concurrency and chunk sizes reduce allocation spikes. Live memory is a changing snapshot and inaccessible pages/unsupported encodings/changed class names remain coverage limitations.

## UI

The application is 624 x 384, with proportional 20% scaling and higher-resolution font rasterization. The report preserves a centered PBS header, category panel on the left and results on the right, with fully restyled typography and six distinct vector category icons. No particle background. Search, empty states and expandable evidence remain available. `report-preview.html` contains clearly labeled synthetic data.

## Validation

Release build passed. ScannerTests checked all 997 supplied UTF-8 rules, case matching, every split point of representative ASCII/Unicode strings, UTF-16LE including Japanese, exact offsets, overlap suppression and a benign mixin fixture. Six session packaging tests passed. Report payload/resource/HTML-injection escaping and JavaScript syntax checks passed.

Live Minecraft detection accuracy, native scaling behavior and final visual layout remain unverified. Browser policy blocked the local-file preview. Source and previous executable are in backups/before-report-redesign.

## Mod, DLL and fileless review update

Mod inspection uses launch settings to discover candidate mod folders and classpath JARs. It reads bounded archives and Java class constant pools without executing mods. Findings include matched rules, obfuscator markers, short-name heuristics, manifest agent capabilities and limited code-reference combinations. Each archive finding includes its path, SHA-256 and evidence. This is static indicator analysis, not a determination of runtime behavior or proof of cheating. Candidate folders do not prove every JAR was loaded. Nested archives are bounded; skipped inputs appear in notes.

DLL review compares initial/final Java module snapshots and correlates absolute DLL paths from running rundll32 commands. Process Hacker/System Informer presence is informational. Historical unloads, short load/unload cycles, manual maps and injector attribution are not covered.

Fileless review reads up to 500 events per PowerShell channel from the past 24 hours (IDs 400/800/4104). It flags combinations involving download-and-expression execution, encoded assembly loading, or unmanaged allocation/delegates. Reports contain channel, record ID and matched indicator description, not raw scripts. These are system-wide text indicators, not Minecraft attribution or proof of execution. Missing logs and skipped events mean incomplete coverage. Split scripts and unlogged behavior can be missed. The supplied Fileless reference was inspected only; PBS does not execute it, download WinPmem, or dump physical RAM.

Report fix: search icon ID is distinct from search input ID; the former collision caused render() to fail before listing findings. Added DOM regression coverage for filters, search and expandable evidence, subtle transitions with reduced-motion support, a smaller app spinner, real memory byte progress and separate post-memory scan stages.

## Instance scope and false-positive correction

Classpath JARs are no longer treated as mod candidates: Fabric Loader and other launcher/runtime libraries must not consume the mod budget. The active explicit gameDir/mods folder is inspected. Missing gameDir is reported as unresolved; PBS does not guess another profile or scan every installed instance. External custom mod locations remain uncovered.

User-supplied generic names are retained as informational notes, not warning/detection entries, because names in JVM memory cannot be attributed to a mod and are not behavior evidence. Mod string observations now require a complete constant-pool string match, rather than substrings. Existing specific class signatures and separate structural checks remain in place. Regenerate reports using the new EXE to apply this classification.

## Context attribution false-positive fix

Established localhost connections are correlated using the selected target PID, both IPv4 addresses, both ports, and established state at both ends. A single matching port is no longer enough. Connections produce one contextual note, regardless of whether the peer is Modrinth, a known application or an unknown executable. They never establish DLL loading or injection by themselves and no longer generate the three duplicate localhost/generic cheat findings. Existing independent target-memory checks remain unchanged.

MSBuild and other dual-use executable presence, plus historical BAM executable records, are context notes. Executable name/presence does not establish malicious proxy execution or Java access. PowerShell indicators without attribution to the selected Java process are context notes with channel/record provenance, not findings. Raw script bodies are not included.

ContextTests verifies exact endpoint matching, rejection of wrong ports/addresses/PIDs/states, note deduplication and absence of findings for context-only observations. Fileless classifier and memory matching regressions also pass. Live injection classification was not validated by these tests.

## Results usability update

The report retains left categories/right findings. Added a plain-language overview, category descriptions, evidence-first finding bodies, nested technical details, source/evidence search, and expand/collapse-visible actions. Technical scan coverage is available in the sidebar. Zero findings do not imply complete coverage or a clean verdict. File fingerprints and memory addresses are secondary; unavailable fields are omitted. Added entry/expansion transitions with reduced-motion support. No hover overlays were introduced.

Build, payload escaping and DOM regression tests passed, including empty states, filtering, expansion persistence, evidence search and nested details. Browser visual appearance was not verified in this pass. Existing HTML files remain unchanged; new scans produce the updated report.

## File location controls

Findings with absolute local Windows drive paths now expose Open location (containing folder) and Copy file path. Nested JAR references resolve to the outer archive. Event-log identifiers and unsupported path formats do not show folder links. File URL path segments are encoded. Clipboard denial/unavailability reveals a selected read-only path for manual copy. Browser restrictions on file links remain enforced; no protocol handler or local server is installed. Build and DOM tests passed, including nested JARs, Unicode/special characters, invalid schemes, and clipboard fallback. Opening folders in the user's browser was not live-tested.

## Native File Explorer links

New reports use rootscanner://location/<random-token>, not file:// folder links. During normal report generation Root registers a per-user Windows URL handler pointing to its current executable. Clicking a report link may require the browser's external-app confirmation. Root handles the request before initializing the scanner, opens Explorer and selects an existing file, or opens its existing parent when the file is missing. It never executes the recorded file.

Tokens resolve only to local drive paths saved under %TEMP%/RootScanner/locations. Nonlocal paths, traversal, alternate streams and arbitrary URL schemes are rejected. Nested JAR references resolve to the outer archive. Deleting the token files or moving the executable can invalidate old links; a fresh scan refreshes registration and generates new links. Copy path remains available. Preview generation never registers a handler.

Build, native token/path tests and report DOM tests passed. Browser-to-Explorer end-to-end behavior was not live-tested in this pass.
