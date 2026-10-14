# Fileless staging review update — 2026-10-14

Based on the supplied screenshots: a separately launched hosting executable serves a loopback artifact; MSBuild consumes a project; a DLL contains a PNG GUI asset. The screenshots describe this arrangement but do not provide an executable sample or an observed process trace.

Changes:

- Removed the recent-file review's blanket `microsoft\\edge` exclusion, which also excluded EdgeUpdate. Added the current user's LocalAppData/Microsoft/EdgeUpdate directory to the bounded review and prioritized it before broad drive walks. Existing recency, file count and size limits still apply; old or inaccessible files may be missed.
- Added inline MSBuild capability-combination recognition for UsingTask/CodeTaskFactory, code bodies, Java targeting, acquisition/embedded-base64, remote writes/mapping, and remote execution APIs. All groups are required. ASCII and UTF-16 are supported; this is static text context, not an XML execution interpreter or proof of injection.
- Extended project artifact coverage to .csproj, .proj and .targets alongside .xml. Source can contain comments or unused code, so these observations stay contextual.
- Recorded image paths for network/build-related candidate processes without trusting browser/update folders. Existing exact endpoint correlation works independently of the server's parent, image name or selected port. Network captures remain snapshots and may miss a completed download.
- Clarified image-plus-code-load event wording: a PNG embedded as GUI content is not itself a disguised executable.

Existing process-GUID and lifetime-anchored event correlation continues to report actual cross-process thread creation or the more limited evidence of write-capable access. Nothing in this change treats a listening port, hosting.exe name, EdgeUpdate directory, base64 string or PNG asset alone as proof of cheating. Existing telemetry must be available to recover exited processes/threads; no logging service was installed.

Validation: 66 injection-chain/negative regression checks passed, including direct MSBuild activity without a server ancestry dependency, update-directory source images, embedded payloads, UTF-16, missing capability groups, and benign asset/name-only input. Fileless, journal/advanced/system and socket-context suites passed. GUI Root.exe and ScanProcess.exe rebuilt. No supplied hosting binary or live injection was executed; actual detection of the depicted setup remains unverified.
