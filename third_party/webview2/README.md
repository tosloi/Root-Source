# Microsoft WebView2 SDK

Native headers from Microsoft.Web.WebView2 1.0.4258.31. License and notices are retained.

No compiled loader is committed. CMake downloads the exact SDK version from the official NuGet endpoint and verifies its SHA-256 before linking the x64 static loader from the build directory. The download is a build dependency, not a scanner runtime download.

The installed Evergreen WebView2 Runtime is required when running the scanner.
Official guidance: https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution
