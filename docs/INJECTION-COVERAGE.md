# Injection coverage update — 2026-10-09

## What changed

This update addresses the described MSBuild → loopback download → Java injection chain using independent observations. It does not depend on one port, PNG filename, an embedded JAR, or decrypting an unknown payload.

- Existing Sysmon events 1, 3, 8, 10 and 25 are joined by process GUID, image, lifetime and bounded timing. The selected Java process must have a matching creation record. This prevents historical/recycled PIDs being assigned to a new game session.
- MSBuild or a recorded descendant creating a thread in the selected Java process is a review finding, even if the thread has ended. A loopback-connected source creating a thread is also a review finding.
- Write-access events require both a build lineage and preceding loopback activity to become a correlated review finding. Standalone handle rights remain context. They do not prove an APC, thread hijack, or memory write.
- Existing Sysmon image-tampering records are attributed to the selected Java lifetime.
- Live MSBuild candidates include node-reuse processes and their immediate children. Exact live loopback peers support IPv4 127/8, IPv6 ::1 and IPv4-mapped IPv6, on arbitrary ports. Listener presence alone is not proof of injection.
- Candidate memory now walks beyond each region's first 64 KB, preferring private/mapped allocations before image pages. An 8 KB overlap retains short signatures crossing readable chunk boundaries. UTF-16 and additional HTTP transfer/memory APIs are recognized.
- A live candidate with co-located download/loopback/remote-memory/Java markers can be correlated with VM_WRITE + VM_OPERATION rights to the actual selected process object. Source creation time must still match. This path does not require Sysmon.
- Removed the legacy 16-bit PID/handle snapshot pass. The extended handle table preserves full-width values, has bounded buffer growth, and reports unavailable coverage. Windows and Program Files paths no longer automatically suppress event access review.
- MSBuild presence, localhost sockets, and cryptographic APIs alone are not new injection findings. New behavioral findings use Suspicious/review severity and state exactly what was recorded.

## Budgets and limitations

Historical actions: 24 hours, at most 512 selected-target action records, 64 target creation records, 32 source/ancestor identities, 128 network records per identity, 4096 total rendered events and an 8-second collection budget. Classifier ancestry is at most five identities; network activity must precede the action by no more than 120 seconds. Event creation times must match the current target start within two seconds. Missing creation records or delayed timestamps can prevent attribution.

Live candidate memory: 32 MB of attempted reads and two seconds per candidate, eight seconds across candidates. Live handle review: bounded 64 MB snapshot, four growth retries and three seconds for correlation. Read failures, missing logs and reached limits are coverage gaps. Short-lived connections, closed handles, inaccessible/protected processes, overwritten telemetry, encrypted/erased markers and activity outside these limits can remain undetected. These are snapshots and existing log analysis, not an always-running kernel sensor.

Encryption does not hide already-recorded process/thread/access events, but those events cannot establish that downloaded bytes were a DLL, a PNG, encrypted, or never written to disk. A benign developer/debugger can exhibit related behavior; manual review remains necessary. No Sysmon installation, driver, logging policy change or machine reboot is performed by this update.

## Validation

- InjectionTests: 52 checks, including positive chains, negative attribution, timestamps, source/target GUID mismatch, large PIDs, all IPv4 loopback addresses, IPv6 and benign crypto-only markers.
- ContextTests: exact reverse socket endpoints, wrong port/state/PID/scope rejected; context does not become detections.
- JournalProgressTests: genuine PE evidence in a cache-like allocation remains visible; benign native stubs and ordinary Java class bytes stay unflagged; bounded completion.
- JournalTests: existing scanner fixture suite retained.
- Read-only event-reader probe on this machine returns Windows error 15007 (channel absent) and records incomplete telemetry. A full positive Windows Sysmon event pipeline has not been exercised here.
- The specific reported client is unverified: no XML, payload or event log was available. Passing synthetic evidence fixtures is not a claim of real-client detection.

## Primary references reviewed

- [Microsoft Sysmon event semantics, GUID identity and default logging](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Sysmon event correlation concepts](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
- [Windows structured event rendering](https://learn.microsoft.com/en-us/windows/win32/wes/rendering-events)
- [EvtQuery and result handling](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery)
- [IPv4/IPv6 owner-PID TCP tables](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable)
- [MSBuild inline tasks and CodeTaskFactory](https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-inline-tasks)
- [VirtualQueryEx and copy-on-write limitations](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)

The last reference is an audit limitation: MEM_IMAGE alone does not prove a page is unchanged. This update does not claim comprehensive module-stomping detection.


## 2026-10-10 review: source-independent remote threads and section extents

Fixed a coverage gap: correlated Sysmon event 8 no longer requires MSBuild ancestry or loopback traffic. Source creation GUID/PID/image and chronology plus the current Java target creation identity remain required. A browser-named source receives the same treatment as any other source. Reports describe recorded external thread creation for review, not a proven cheat or download. Event 10 write rights still require corroboration.

Mapping validation now walks the full virtual extent of every PE section across VirtualQueryEx region boundaries. A readable first page cannot stand in for an inaccessible section tail. This strengthens evidence quality; it is not a new claim to detect all manual maps.

Validation: InjectionTests 55 checks; MappingTests 27 checks; ContextTests passed. Added browser remote-thread/no-network, browser presence-only, missing source identity, access-only, inaccessible section tail, and valid section extent cases. Fixtures are synthetic; the reported Edge client has not been reproduced.

Documentation reviewed:
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events : events represent observed behavior, and event 8 does not require a network or build event.
- https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex : results cover contiguous regions with matching attributes; modified copy-on-write image pages can remain MEM_IMAGE.

Remaining audit work: mapping capture currently excludes MEM_IMAGE (so image-backed modifications require separate validation), only captures candidate layouts early, and relies on surviving PE/section metadata. APC/hijacked existing-thread execution need not generate event 8. Missing telemetry and activity completed before the scan remain gaps. A private working-set page alone is not evidence of malicious modification. These are coverage limitations, not verified bypasses of the full scanner.


## Final mapping pass

The end-of-scan review now performs a second bounded memory inventory (same 128 MB / 3-second limits) and merges candidates by base/allocation with the initial snapshot. Early evidence remains available if a mapping is removed; a candidate first observed in the final pass is explicitly not assigned a creation time. PID/lifetime/liveness are checked before and after the final capture. Duplicate candidates do not become duplicate findings.

MappingTests adds a real self-process transition: the initial capture sees only non-executable fixture data; after executable protection is applied, the final capture records the coherent PE layout. No fixture code executes. A stable mapping present in both passes produces one finding. The scanner is still a pair of bounded snapshots, not continuous monitoring.

Additional documentation reviewed: [QueueUserAPC](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc) describes callbacks queued to an existing thread; absence of new-thread telemetry cannot rule this activity out. [PSAPI_WORKING_SET_EX_BLOCK](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-psapi_working_set_ex_block) requires checking page validity before interpreting working-set flags; non-shared executable image pages alone do not establish malicious intent. Image-backed integrity validation and metadata-free mappings remain audit work.


## Image-backed code audit

Replaced the DLL-forensics rule that inspected only 64 initial .text bytes and asserted cheating from RWX or copy-on-write alone. The replacement compares chunks throughout non-writable executable sections, regardless of section name, against the current disk bytes normalized for standard AMD64 DIR64 base relocations. It checks remote PE timestamp/machine/image size/checksum fields, requires MEM_IMAGE pages belonging to the module, excludes IAT-overlapping chunks and unsupported dynamic/hybrid relocation layouts, and re-reads substantial differences to reject unstable observations. A stable difference above 64 bytes and one quarter of a chunk (minimum 256-byte chunk) is reported as Suspicious/review, not attributed to an injector. Small hooks alone are not reported by this rule.

Bounds: 64 MB maximum input file, 1 MB sampled per module, 16 MB total attempted code reads, 4-second cooperative comparison deadline. File I/O itself is synchronous. Unsupported metadata, unavailable pages, and limits appear in coverage notes. Current disk content is not an attested baseline; disk replacement and legitimate instrumentation remain limitations. The earlier snapshots still cover private/mapped structured layouts separately.

Primary reference: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format (section RVAs/raw offsets, base relocation blocks and DIR64 entries, load configuration). The comparison does not change remote memory or execute fixture code.

ImageCodeTests exercises ASLR normalization, changes beyond the first code page, small-hook negative case, truncated headers, malformed relocation blocks/types, missing relocations, loader slots, writable sections, out-of-file extents, and unsupported dynamic relocations. Other legacy hook rules in AdvancedDetections.cpp still require a separate false-positive/corroboration audit.


## Target export address correction

AdvancedDetections hook and telemetry checks previously passed local GetProcAddress addresses into remote ReadProcessMemory. They now parse named exports in the target module snapshot instead. The resolver bounds module extents, PE headers, arrays, name length, ordinals, executable destinations and lookup time (50 ms/name). Forwarded exports are currently unavailable, not resolved using scanner-local addresses; unavailable counts are included in notes. No DLL is loaded locally merely to guess a target address. Modules absent from the local scanner can now be inspected when present in Java.

The same review removed the dormant-hook verdict based only on a private working-set page with writable/private protection. That observation is context; no restoration, external writer, or concealment intent can be inferred from it alone. Other prologue-pattern and trampoline classifications remain subject to further review.

RemoteExportTests covers an inert mapped export at its actual base, missing names, forwarded entries, invalid ordinals, non-executable targets, truncated modules, excessive export counts, and a real ntdll NtClose comparison against Windows GetProcAddress in the test process. No fixture instructions execute.


## Forwarded target exports

Extended target export resolution to follow named and ordinal forwarders through the target module inventory. Forwarder strings are bounded to the export directory, and final addresses must be executable. Chains are limited to eight hops and a cooperative 250 ms deadline (50 ms per export lookup); cycles, malformed ordinals, missing hosts and unresolved API-set contracts remain unavailable. There is no local GetProcAddress fallback or DLL loading. This supersedes the earlier direct-export-only limitation for ordinary loaded forwarder hosts.

Reference: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format — forwarder RVAs name another DLL export or an ordinal; ordinal indexes subtract the export Base. Tests now include two independent inert module allocations, named/ordinal forwarding, missing host, invalid ordinal, and one-/two-module cycles.


## Thread context validity and pause duration

AdvancedDetections previously requested context on running threads; Microsoft documents those contexts as invalid. Both context consumers now use one shared sequence: validate target ownership, suspend once, capture context, resume once, then perform allocations/logging/memory analysis. Existing suspension counts are preserved. The scanner process itself is skipped. Suspend/read/resume failures are explicit; a failed resume never yields a usable snapshot. Sampling briefly pauses a target thread and is not purely passive. There is no thread-memory analysis during the pause.

Hardware breakpoint review requires a nonzero address in a DR7-enabled slot. Stale disabled DR0-DR3 values no longer suffice, and enabled breakpoints are review evidence rather than proof of a VEH cheat. Runtime validation includes a controlled child process created suspended, real context capture, verification that its original suspension count survives, and normal exit after the caller resumes it. ThreadSnapshotTests: 19 checks. No game thread was used in these tests.

Reference: https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext . Remaining audit issue: raw words read from a stack after resuming are not an unwound call stack, and private executable memory alone does not distinguish JVM/native runtime code from injection. Those existing classifiers require further correlation work.
