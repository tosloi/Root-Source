# Native module false positives

Report `scan-3934437 (1).html` contained three Generic Cheat Injection findings based on module presence/location: TikTok LIVE Studio's game_detour_64.dll, a temporary liblame4j.dll extraction, and shaderc.dll in an instance natives directory. The recorded evidence did not establish cheat injection.

Loaded third-party modules now produce inventory context rather than detections based on AppData, Temp, Downloads, game directories, or launcher profiles. Failed Authenticode verification likewise remains context rather than an independent suspicious finding. This does not certify these binaries as benign or add a filename-based exemption.

The separate loaded-module client-marker scan and process-memory mapping checks remain active. The redundant Program Files signature branch was removed because the common non-system module signature scan already covers it.

ContextTests includes the three report paths and an unknown Downloads DLL, verifying inventory notes are deduplicated without incrementing finding counts. Existing mapping, injection, and journal fixtures validate that independent checks remain functional. These fixtures do not replace a fresh scan on the affected machine; the original HTML remains a historical report.
