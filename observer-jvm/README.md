# Optional Root JVM observer

This Windows x64 startup agent is optional. It must be enabled before the activity to be recorded. It uses the supported JVMTI API; no Attach or injection step is used. It does not change game bytecode or replace native binding destinations.

Add this JVM argument in the launcher, using the delivered DLL's full path:

    -agentpath:"C:\Path\To\RootJvmObserver.dll"

Restart Minecraft after adding it. Run the matching Root.exe to import records for that JVM's PID and creation time. Remove the argument and restart to disable recording. Do not add a javaagent argument for this DLL.

Records are stored at %TEMP%\RootJvmObserver\session-PID-CREATIONTIME.jsonl. They include class signatures, monotonic tags, native method names/descriptors/addresses, setup errors and observer capabilities. Names may reveal installed mods; keep recordings private unless deliberately sharing them. No network upload is implemented by the observer.

The initial GetLoadedClasses snapshot is followed by ClassPrepare and NativeMethodBind callbacks. Tagged class-object ObjectFree events preserve a reclamation history without erasing earlier identities. Normal class unloading/GC can cause reclamation. This is not a self-destruct verdict. Already-lost activity cannot be reconstructed. Unprepared classes loaded after baseline may not appear until prepared. Native bindings registered before callbacks were enabled may not appear.

GetCapabilities and GetPotentialCapabilities describe only this agent's JVMTI environment. They cannot enumerate every other agent's capabilities. Root does not claim comprehensive cross-agent JVMTI inspection. The observer requests tagging, object-free and native-bind events, not redefinition or retransformation. Those requested capabilities and event callbacks may affect performance; test with your launcher/modpack first.

Limits: 100,000 records or 32 MiB per process, bounded signature lengths; the scanner reads at most 33 MiB/100,001 records/two seconds, rejects gaps/incorrect session identities/malformed records and marks incomplete coverage. Local files are not independently authenticated and are not proof of cheating. A force-killed JVM can leave an incomplete final line. No permanent service or background watcher is installed.

Build using CMake with JAVA_HOME set to a local JDK. It is a separate target from the scanner and is never loaded automatically. Owned-JVM validation was run on JDK 17, not every Minecraft/JDK/modpack combination.

## Class-load code review update

The updated observer analyzes complete class bytes delivered to ClassFileLoadHook, including JNI-defined classes. It never replaces class bytes or triggers retransformation. This callback precedes final class-definition success, so its records do not prove that a class loaded or a method ran. Prior baseline classes are not retroactively recovered. Review patterns describe connected typed combat/aim instruction paths and may also occur in legitimate camera, accessibility or combat mods.

Analysis bounds: 100,000 callbacks, 64 MiB total candidate input, 1 MiB per class, fixed per-class parsing/instruction/state limits. Limit/unsupported records make coverage limited and do not erase earlier records. The observer performs synchronous bounded work during class loading; added startup/load overhead has not been measured in a full modpack. It is a test version. Recorded code reviews persist after strings are cleared or classes disappear, but local history can be modified and cannot prove self-destruct intent.

Class parsing is selected by a Minecraft internal-name reference; non-Minecraft classes are not analyzed as combat candidates. Text alone produces no code-review finding. The supported typed instruction rules determine findings. This avoids spending the parser budget on platform classes. Other games, renamed Minecraft APIs and unsupported mappings remain gaps.
