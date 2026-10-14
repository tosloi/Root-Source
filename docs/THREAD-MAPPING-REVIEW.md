# Thread and mapping correlation

Thread sampling is centralized in AdvancedDetections, with a 256-thread / 3-second limit after its mapping inventory. Duplicate sampling in DllForensics was removed.

Starts and captured instruction pointers produce review findings only when correlated with a revalidated PE layout in the same executable allocation. The selected process lifetime must match. JVM cache heuristics do not suppress this independent PE evidence.

Raw stack words and currently free addresses remain context: neither proves execution, an unwound frame, or intentional unloading. Stack memory is read after resuming the thread. Metadata-free native code and activity outside the bounded snapshots remain limitations; other event and image-code checks are independent.

Mapping tests cover thread/layout correlation, raw stack negatives, executable memory without a PE layout, and process-lifetime mismatch.

Reference: https://learn.microsoft.com/en-us/windows/win32/api/dbghelp/nf-dbghelp-stackwalk
