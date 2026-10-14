# Report 34762578 false positives

The report contained 12 findings. Seven came from generic rotation/combat API references, agent manifest metadata, short obfuscated names, or clock events. These now become contextual scan notes rather than findings. This changes the evidence policy generally rather than trusting a filename or launcher path. Bloom and BAM rule implementations are unchanged.

The clock query now requests Security event 4616 only, removing the unrelated event ID 1 and the duplicate claim about changes since boot.

Validation:
- Release build, ModTests, RuntimeJarTests and real Java late-loader fixture passed.
- Reanalyzed the actual client-intermediary, obfuscated Minecraft and sponge-mixin JARs referenced in the report: zero findings.
- The referenced temporary theseus.jar no longer exists. Its exact bytes could not be retested; manifest capability handling is covered by the existing manifest fixture.
- Existing reports are historical and are not rewritten. A fresh scan is needed.
- Clock event behavior was inspected in source and compiled; no system clock was changed to generate a test event.

This does not establish that every heuristic is false-positive-free or that closed/in-memory-only payloads can always be recovered.
