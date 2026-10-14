# Supplied Doomsday JAR: static analysis

Input: vek2ne81loh.jar, SHA-256 BDCB9BD162125D9831878E8494046DFC9411A7625E4CA1772BA91B0F87AAAE09.

Analysis used CFR 0.152 from https://www.benf.org/other/cfr/. The target JAR was treated as data; no target classes or native payloads were executed. Original sample unchanged. Decompiled output has duplicate-name/type/control-flow artifacts and is not equivalent to clean original source.

## Confirmed loader chain

1. Manifest Main-Class is net.java.n. Its initializer constructs the embedded resource name and references net/java/a through net/java/e. The constructor obtains decoded class records through l.a() and l.b(), reads class names and byte arrays, and stores them in a map. Its overridden loadClass defines these classes directly from bytes. Main reflectively calls the recovered class a.main.
2. net.java.l implements resource decoding and LZMA-style decompression. Independently reproducing the resource XOR and decompression as data recovered 305 valid Java class records from net/java/a. Classes are saved in decoded/classes.jar and decoded-source. Two additional decoded resources contain supporting native libraries and architecture-specific raw native payloads.
3. Recovered au.java defaults inject_mode to shellcode, inject_attach_mode to Thread, and inject_run_in_a_new_thread to true. These are defaults, not a record of the settings selected during the user's test.
4. The shellcode branch in is.java queries the target architecture, selects a raw native payload through jx, prepares payload/configuration data and calls fj.a(targetPid, codeBytes, argumentBytes). fj builds a native request with operation selector 3, the target PID and both buffers. fi.a initializes the native bridge, and a.a dispatches through a reflected method; a.n is a native entrypoint.
5. jx parses three architecture entries and prepares native code plus a trailing parameter area. This is raw code loading, not a requirement to load a conventional PE DLL with surviving MZ/PE headers.
6. The alternate JVMTI-agent branch in is.java prepares an agent and issues a load request through fj. The outer archive also offers Premain-Class net.java.f for launch-time Java-agent use. These alternate paths must not be confused with proof that the tested run used JVMTI attachment.
7. Loader bootstrap code includes JNA-backed allocation/protection/function-pointer helpers and a separate Windows Attach implementation in jz using attach.dll and WindowsVirtualMachine/VirtualMachineImpl entrypoints. Some bootstrap code did not decompile cleanly. Local VirtualAlloc/VirtualProtect helpers do not by themselves establish which remote Windows APIs the native dispatcher uses.

## Direct match to the live injection experiment

The decoded architecture-2 (x64) native payload is 395,775 bytes. The 256 code bytes previously read from Minecraft at the observed new thread's start are present in this payload at offset 0x1AC58. Its first 64 bytes also exactly match the recorded allocation prefix. See native-live-comparison.json.

In the earlier authorized live test, a new thread started at allocation base + 0x1AC58 outside the loader module inventory. The code remained in executable MEM_PRIVATE memory after the thread ended. Together with the exact archive-derived byte matches, this directly ties the observed native allocation to the supplied sample. This is substantially stronger evidence than the doomsdayclient text marker.

## Boundaries of the findings

The Java-side shellcode path and embedded native-code identity are confirmed. The recovered iq.java includes error handling for locating JNI_GetCreatedJavaVMs, acquiring a VM/JNI environment, detecting Minecraft and installing hooks; this supports the intended JVM bootstrap stages but does not substitute for native control-flow analysis.

The native dispatcher has not been fully disassembled/decompiled. Therefore this analysis does not assert an exact remote API sequence such as OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread, nor a specific APC/hijack mechanism. API names absent from Java may be resolved inside native code. A complete native control-flow audit remains separate work.

The self-destruct report showed retained native code at the same allocation; it does not establish why it was retained or whether all cheat behavior stopped. The final remotely obtained/runtime payload and its cleanup logic are not fully recovered here.

## Implication for the scanner

The default path can leave headerless native code rather than a conventional PE mapping. Generic coverage should correlate executable-private-memory provenance with observed thread execution and external activity while distinguishing JVM-generated code. PE-header scans and open-JAR inventory alone cannot cover this path. The existing rule is archive-derived native-byte recognition, still specific to this loader version; it must not be represented as a general injection detector.

## Additional forensic pass, 2026-10-11

Extracted all eight supporting libraries from resource b without loading them. The x64 Windows helper is a 5,632-byte PE with SHA-256 3fac7db73b105c20465e965f0a68682166f341dfe624f7c630755e8846b8d992. Its exports are JNI_OnLoad (RVA 0x15cc) and Agent_OnAttach (RVA 0x17f8); its static imports are GetModuleHandleA and GetProcAddress. Disassembly of its initialization routine at RVA 0x134f revealed a 16-byte XOR key and encrypted names. Independently decoding the referenced bytes recovered VirtualAlloc, VirtualFree, VirtualProtect, CreateFileA, ReadFile and CloseHandle. See helper-resolved-imports.json and helper-x64-disassembly.txt. These are local bootstrap/file operations, not proof of remote allocation or remote thread creation.

Reproduced the resource-name hash and XOR decoder from hi.java/a.java. It exactly reproduces the previously recovered a/b/c resources and additionally recovers d (562,479 bytes) and e (42,740 bytes). These additional resources have not been fully interpreted.

Disassembled the raw x64 payload using a COFF inspection container and the installed Visual Studio disassembler. No target code was run. At payload offset 0x1ac58, the observed thread-start bytes form a complete native wrapper: it saves registers, calls offset 0x1abcc, restores registers and returns. The raw payload's separate metadata-derived bootstrap entry is 0x1287; it must not be confused with the observed thread entry. Linear disassembly of the whole blob includes data and is not a complete control-flow reconstruction.

The repeatable correlate_evidence.py check passed: original JAR SHA-256, 256 saved thread-start bytes, 64 allocation-prefix bytes, observed thread address relative to allocation, exclusion from all recorded module ranges, and all three supplied report states. forensic-correlation.json retains input hashes, the observed event, native findings and limitations. The observer timestamp is about 14 ms before the thread creation timestamp because polling stamped the iteration before enumeration; creation time is preserved separately. Report process-start strings are compared verbatim, not normalized to UTC.

No javaw process was running during this pass, so there is no new live scan. No production detection rule was changed or rebuilt during this forensic pass. The exact remote native API sequence and external writer remain unverified.

### Concrete generic-detection gap

The existing RemoteThreadChecks.cpp correlation requires both a matching live thread and an executable private **PE**. The controlled sample had a short-lived thread and headerless native code, so that check cannot explain the retained allocation. Existing reports also say Sysmon logging was unavailable. Simply removing the PE requirement would not repair the missing historical telemetry.

A future generic check needs trustworthy thread-creation evidence tied to the target process lifetime, retention after the thread exits, and validation of its start allocation while the event is captured. External-source attribution requires suitable creation telemetry; the current polling observer records new threads but cannot identify their creator. Private executable memory alone is insufficient because Java generates executable code. Neither this report nor the current sample-specific fingerprint should be labeled universal injection detection.
