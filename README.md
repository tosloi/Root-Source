# Root Scanner

**A Minecraft Java screenshare scanner for Windows.**

Root helps players and reviewers check a running Minecraft instance for cheat-related findings and unexpected modifications. Open the scanner, let it finish, and review the results in a local HTML report.

## Getting started

1. Start Minecraft Java Edition and leave it running.
2. Open **Root.exe** from the `release` folder.
3. Select **scan**. Root finds a running Minecraft instance and starts checking it. If several instances are open, close the ones you do not want checked.
4. Follow the loading bar and status message while the scan runs.
5. When it finishes, select **Show results**.

Use a 64-bit Windows PC with a running Minecraft Java instance and [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/). The menu is embedded in Root.exe; it does not need separate HTML files. If a check cannot access something it needs, review the coverage notes; administrator permissions may be needed for some checks.

## What Root can flag

Root includes checks for named cheat clients, potentially injected components, suspicious game modifications, and signs of removed or disguised cheat-related files. Some results are general observations that need a closer look rather than a named-client result.

The current build includes checks associated with these clients:

| | | |
| --- | --- | --- |
| Meteor | Wurst | Vape |
| Drip Lite | Raven b+ | Slinky |
| Entropy | Dream | Bloom |
| Kura | Karma | Doomsday |
| Augustus | Novoline | LiquidBounce |
| Rise | Astolfo | Tenacity |
| Moon | Aristois | Future |
| RusherHack | Oringo | Whoami |
| Arctic | Vora | |

This list describes checks included in the current build. It does not guarantee detection of every version or configuration. A finding needs review, and an empty report does not guarantee that a client is cheat-free.

## Reading your results

The report keeps categories on the left and findings on the right. Start with the overview, then click a finding to see what was recorded.

| Category | What it means |
| --- | --- |
| **Detections** | A detection rule matched. Review the recorded evidence before making a decision. |
| **Warnings** | Something needs attention but may have a legitimate explanation. |
| **Suspicious** | An unusual observation needs further review. |
| **System integrity** | Observations about system state that may matter to the review. |
| **Bypass indicators** | Observations that may affect a scan; they do not by themselves establish an intentional bypass. |

**Check notes** explain incomplete checks and provide additional context. Ordinary launcher connections or unrelated applications should not be treated as proof of cheating. Multiple occurrences of one finding are not multiple confirmed cheats.

### Report controls

- **Search** by finding name, source path, or evidence.
- **Expand visible findings** to read several entries at once.
- **Technical details** shows extra information when needed.
- **Open location** opens Windows File Explorer for a provided local file path. Accept the browser's **Open Root** prompt if it appears.
- **Copy file path** lets you open a location manually if the link is unavailable.

Reports are saved under `%TEMP%\RootScanner`. Keep the report if you need it later, since temporary files can be cleared. Run a new scan after updating Root to get the latest report features.

## Local scans and session PINs

A regular build saves results locally. A personalized build can include a session PIN and submit results to its configured session service. Website delivery depends on that service being available; the local report remains available if an upload fails.

## If something looks wrong

Check the finding's explanation and source before taking action. Legitimate mods and applications can produce findings too.

When reporting a possible false positive or missed detection, include:

- The finding name and relevant evidence.
- Your Minecraft version, launcher, and mod loader.
- The mod or client version involved and what you expected.

Root's game checks are read-only. It does not remove mods, change game settings, or ban players. Reviewers make the final decision.

## Building from source

Use Visual Studio with Desktop development with C++, a Windows SDK, and CMake. Build for x64:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release --target MinecraftScanner
```

The scanner menu uses WebView2. Its native SDK headers are included under `third_party/webview2`; CMake downloads the pinned static loader from Microsoft NuGet into the build directory; users need the WebView2 Runtime. HTML, styles, scripts, and the static app icon are embedded in the executable. ImGui, GLFW, and OpenGL are no longer used.

The scanner and Discord bot are separate projects. Bot source, credentials, scan reports, and local analysis material are excluded from this repository and the scanner package.

---

Created by **tosloi**.

## Source-only publication

This tree contains scanner source, build/test scripts, required image assets, and dependency source/licenses. It excludes scanner executables, DLLs, drivers, static libraries, compiled fixtures, sample archives, build outputs, bot code, credentials, signing keys, scan reports, local investigation documents, and observer recordings. Detection catalogs contain metadata/hashes, not the referenced binaries.

The scanner source matches the local development snapshot except anonymized test-only usernames. Publication changes are limited to build dependency acquisition, ignore rules, and documentation. Required PNG/ICO/WebP assets are image resources, not runnable programs.

CMake downloads miniz and the pinned Microsoft WebView2 SDK when configuring. Visual Studio Desktop development with C++, a Windows SDK, CMake 3.22+, Python 3, and network access for those dependencies are required. The optional JVM observer builds separately and requires a JDK. A normal build creates a new local, non-exportable Windows CNG signing identity; no existing private signing key is published. VMProtect is optional and its proprietary SDK is not included.

This source publication is not a claim that arbitrary builds are independently audited or harmless to execute. Review code and build scripts before running them. No automatic ban is performed by Root.
