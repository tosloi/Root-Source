# Injection update validation — 2026-10-10

The requested documentation review and injection/manual-mapping improvement update is implemented and built. This is not a claim that every injection technique or the reported Edge client is detected.

| Requirement | Implementation and verification |
| --- | --- |
| Review documentation for uncovered techniques and weaknesses | INJECTION-COVERAGE.md records Microsoft references for Sysmon, virtual memory, copy-on-write, PE relocations/exports, APCs, and thread contexts. THREAD-MAPPING-REVIEW.md records the stack interpretation limitation. |
| Improve injection checks | Historical remote-thread evidence no longer requires MSBuild/loopback; target/source identities remain required. Target export resolution replaces local-address assumptions, including bounded forwarders. Thread capture is synchronized and resumes before analysis. |
| Improve manual mapping checks | Initial/final bounded captures, deep page-aligned PE discovery, complete section-region validation, removal observations, and revalidated thread-layout correlation. Image-backed code comparison normalizes standard x64 relocations and checks stable differences. |
| Preserve false-positive safeguards | Module location/signature status, raw stack words, private executable memory alone, stale debug registers, and copy-on-write alone do not establish injection in the updated rules. Existing independent signature rules remain separate. |
| Verify implementation | InjectionTests 55, RemoteExportTests 16, ImageCodeTests 15, MappingTests 33, ThreadSnapshotTests 19; ContextTests, JournalTests, JournalProgressTests passed. Thread tests include a controlled child process; other crafted memory fixtures execute no payload code. |
| Produce executable | Release build succeeded; release/Root.exe matches build/Release/Root.exe, SHA-256 CD82746280C4A2971ED00D311F9D36B2E7562539636F04C636F56A810105C89A. |

Remaining coverage limits are explicit, not successful clean checks: missing event logs, activity completed before snapshots, fully erased image metadata, unsupported dynamic/hybrid relocations, unresolved API-set forwarders, and bounded memory/time sampling. APC or hijacking attribution needs evidence beyond an executable pointer. The particular reported Edge-based client remains unverified because no artifact or reproduction was available. No game-session validation is claimed.
