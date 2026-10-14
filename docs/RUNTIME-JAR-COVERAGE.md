# Runtime JAR discovery

The mod analyzer now supplements mod-folder and mapped-file discovery with archive paths from handles owned by the selected process. This can find JARs opened after launch outside the mod folder without requiring a memory-mapped ZIP view. Candidates are passed through the existing archive analyzer; handle presence alone is not a detection.

Discovery validates process creation identity, uses an optional native ProcessHandleInformation snapshot, and duplicates handles only to query disk-file metadata. It does not seek/read the shared file object or close the target's handle. Paths are reopened by the archive analyzer. Handle reuse and file replacement are possible, so this is candidate evidence rather than proof of loaded classes.

Limits: 8 MB snapshot, 4,096 handles, 256 candidates, cooperative 2-second enumeration budget. Individual filesystem metadata queries are synchronous. Unsupported snapshots/access failures and partial coverage appear in notes. Existing archive read/decompression limits still apply.

Two snapshots are collected: scan start and the later mod stage. Scan-start paths are retained only when PID and process creation time match the current selected process. Closed archives can therefore still be analyzed if observed at scan start and still available on disk. The Java fixture verifies this after explicitly closing URLClassLoader, and verifies rejection of a deliberately mismatched creation time. This is not continuous monitoring: an archive opened and closed between both snapshots may be missed.

RuntimeJarTests verifies discovery of an open, unmapped JAR outside mod folders, preservation of the source handle and file position, cancellation, and invalid-target handling. ModTests passes. `python tools/test_runtime_java.py` also passes with Java 21: a controlled URLClassLoader opens a secondary JAR after startup, ScanMods finds its harmless positive signature fixture and hashes the archive, and closing the loader removes its handle while its already-loaded class remains callable.

Structured method-reference parsing now supports a secondary code-loading capability review when URLClassLoader construction and loadClass references coexist, or byte-definition and byte-source references coexist. This is static evidence, not execution or a cheat verdict. Compiled Java loader and text-only negative fixtures pass. Direct custom subclass ownership, reflective loading, cross-class flows, and closed/memory-only payload recovery remain coverage gaps. No live cheat client has been validated.

References:
- https://docs.oracle.com/en/java/javase/26/docs/api/java.base/java/net/URLClassLoader.html
- https://learn.microsoft.com/windows/win32/api/handleapi/nf-handleapi-duplicatehandle
- https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew

## Completion audit

- Discover additional JARs loaded after launch outside the mods folder: verified with a running Java 21 URLClassLoader fixture and target-owned open handles.
- Analyze discovered archives using mod rules and record source/hash: verified with harmless positive-signature archive data; no actual cheat code executed.
- Preserve coverage if an observed loader closes its archive during scanning: verified with retained early paths, plus negative process-identity validation.
- Identify static secondary-loading capability: compiled Java positive and text-only negative fixtures pass; classified as review, not proof of cheating.
- Preserve false-positive correction from report 34762578: generic agent/obfuscation/combat/clock observations remain contextual only; actual available Minecraft/Mixin archives produced no findings.
- Build and existing mod regression suite passed. These checks demonstrate improved coverage, not universal detection of all loaders or recovery of deleted/in-memory-only payloads. Real-client validation remains unavailable.
