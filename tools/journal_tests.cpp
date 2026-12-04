// C++, tools/journal_tests.cpp, MSVC x64
#include "scanner/JournalChecks.hpp"
#include "scanner/AdvancedDetections.hpp"
#include "scanner/SystemForensics.hpp"
#include "scanner/DllForensics.hpp"
#include "scanner/ExecutionReview.hpp"
#include <iostream>
#include <stdexcept>
#include <cassert>

int main() {
    try {
        std::cout << "Testing Journal, Advanced detections & System Forensics...\n";
        wchar_t self[32768]{},system[32768]{};
        if(!GetModuleFileNameW(nullptr,self,32768)||!GetSystemDirectoryW(system,32768))throw std::runtime_error("Signature fixtures unavailable");
        if(scanner::ReviewExecutableSignature(self)!=scanner::FileSignatureState::Unsigned)throw std::runtime_error("Unsigned test executable misclassified");
        if(scanner::ReviewExecutableSignature(std::wstring(system)+L"\\kernel32.dll")!=scanner::FileSignatureState::Signed)throw std::runtime_error("Signed Windows fixture misclassified");
        if(scanner::ReviewExecutableSignature(std::wstring(system)+L"\\RootMissingSignatureFixture.exe")==scanner::FileSignatureState::Unsigned)throw std::runtime_error("Missing executable misclassified as unsigned");
        std::cout<<"PASS unsigned local executable, signed Windows file, missing-file distinction\n";

        scanner::ScanSummary summary;
        std::atomic<bool> cancel = false;

        // 1. Test Journal record processing (deleted and renamed .jar / .dll records)
        std::vector<scanner::UsnJournalRecord> mockRecords;
        {
            scanner::UsnJournalRecord r1;
            r1.fileName = "loader_payload.jar";
            r1.extension = ".jar";
            r1.isDeleted = true;
            r1.timestampStr = "2026-10-03 23:00:00";
            r1.reason = 0x80000000;
            mockRecords.push_back(r1);

            scanner::UsnJournalRecord r2;
            r2.fileName = "hook_x64.dll";
            r2.extension = ".dll";
            r2.isRenamed = true;
            r2.timestampStr = "2026-10-03 23:01:00";
            r2.reason = 0x00002000;
            mockRecords.push_back(r2);

            scanner::UsnJournalRecord r3;
            r3.fileName = "stage_payload.png";
            r3.extension = ".png";
            r3.isDeleted = true;
            r3.timestampStr = "2026-10-04 12:00:00";
            r3.reason = 0x80000000;
            mockRecords.push_back(r3);

            scanner::UsnJournalRecord r4;
            r4.fileName = ".attach_pid" + std::to_string(GetCurrentProcessId());
            r4.extension = ".attach_pid";
            r4.isDeleted = true;
            r4.timestampStr = "2026-10-04 12:05:00";
            r4.reason = 0x80000000;
            mockRecords.push_back(r4);
        }

        // Test Dynamic Attach Background Watcher & Persistent Record Store
        // Own a named pipe only: no client, attach protocol or agent is involved.
        const auto fixturePipe=std::wstring(LR"(\\.\pipe\javatool)")+std::to_wstring(GetCurrentProcessId());
        HANDLE pipeFixture=CreateNamedPipeW(fixturePipe.c_str(),PIPE_ACCESS_INBOUND|FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,512,512,0,nullptr);
        if(pipeFixture==INVALID_HANDLE_VALUE)throw std::runtime_error("Owned pipe fixture creation failed");
        scanner::HasAttachArtifactForPid(GetCurrentProcessId());
        const auto pipeHistory=scanner::GetAttachHistoryForPid(GetCurrentProcessId());
        CloseHandle(pipeFixture);
        bool sawLivePipe=false;
        for(const auto& note:pipeHistory)if(note.find("LIVE_PIPE")!=std::string::npos)sawLivePipe=true;
        if(sawLivePipe)throw std::runtime_error("Random Windows pipe suffix incorrectly interpreted as a target PID");
        scanner::StartAttachWatcher();
        scanner::RecordAttachEvent(GetCurrentProcessId(), "TEST_WATCHER", ".attach_pid" + std::to_string(GetCurrentProcessId()));
        if (!scanner::HasAttachArtifactForPid(GetCurrentProcessId())) {
            throw std::runtime_error("HasAttachArtifactForPid failed for recorded PID");
        }
        if (scanner::HasAttachArtifactForPid(9999999)) {
            throw std::runtime_error("HasAttachArtifactForPid false positive on unattached PID");
        }

        // 2. Allocate an unbacked executable PE region in current process
        void* fakePe = VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakePe) throw std::runtime_error("VirtualAlloc fakePe failed");

        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(fakePe);
        dos->e_magic = IMAGE_DOS_SIGNATURE; // 'MZ'
        dos->e_lfanew = 128;

        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(reinterpret_cast<BYTE*>(fakePe) + 128);
        nt->Signature = IMAGE_NT_SIGNATURE; // 'PE\0\0'

        // Inert padded R11 transfer and RIP-indirect entry: read but never called.
        auto entryFixture=static_cast<unsigned char*>(VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));
        if(!entryFixture)throw std::runtime_error("Entry fixture allocation failed");
        const unsigned char prefix[]={0xf3,0x0f,0x1e,0xfa,0x90,0x49,0xbb};
        memcpy(entryFixture,prefix,sizeof(prefix));memcpy(entryFixture+7,&fakePe,sizeof(fakePe));
        const unsigned char jump[]={0x41,0xff,0xe3};memcpy(entryFixture+15,jump,sizeof(jump));
        DWORD oldProtection{};VirtualProtect(entryFixture,4096,PAGE_EXECUTE_READ,&oldProtection);
        uintptr_t decodedTarget{};std::string decodedType;bool entryUnavailable{};
        const bool decodedEntry=scanner::AnalyzeFunctionPrologue(GetCurrentProcess(),reinterpret_cast<uintptr_t>(entryFixture),decodedTarget,decodedType,&entryUnavailable);
        if(!decodedEntry||entryUnavailable||decodedTarget!=reinterpret_cast<uintptr_t>(fakePe))throw std::runtime_error("Stable padded entry was missed");
        VirtualProtect(entryFixture,4096,PAGE_READWRITE,&oldProtection);
        const unsigned char indirectJump[]={0xff,0x25,58,0,0,0};memcpy(entryFixture,indirectJump,sizeof(indirectJump));
        memcpy(entryFixture+64,&fakePe,sizeof(fakePe));VirtualProtect(entryFixture,4096,PAGE_EXECUTE_READ,&oldProtection);
        if(!scanner::AnalyzeFunctionPrologue(GetCurrentProcess(),reinterpret_cast<uintptr_t>(entryFixture),decodedTarget,decodedType,&entryUnavailable)||
           entryUnavailable||decodedTarget!=reinterpret_cast<uintptr_t>(fakePe))throw std::runtime_error("Stable indirect pointer was missed");
        VirtualProtect(entryFixture,4096,PAGE_READWRITE,&oldProtection);
        const bool decodedData=scanner::AnalyzeFunctionPrologue(GetCurrentProcess(),reinterpret_cast<uintptr_t>(entryFixture),decodedTarget,decodedType,&entryUnavailable);
        VirtualFree(entryFixture,0,MEM_RELEASE);
        if(decodedData||!entryUnavailable||decodedTarget)throw std::runtime_error("Data mapping incorrectly accepted as executable entry");

        // 3. Allocate an in-memory JAR archive in private memory (PK\x03\x04 + META-INF/MANIFEST.MF)
        void* fakeJar = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fakeJar) throw std::runtime_error("VirtualAlloc fakeJar failed");
        BYTE* jarBytes = reinterpret_cast<BYTE*>(fakeJar);
        jarBytes[0] = 0x50; jarBytes[1] = 0x4B; jarBytes[2] = 0x03; jarBytes[3] = 0x04; // PK\x03\x04
        const std::string manifestName = "META-INF/MANIFEST.MF";
        *reinterpret_cast<uint16_t*>(&jarBytes[26]) = static_cast<uint16_t>(manifestName.size());
        *reinterpret_cast<uint16_t*>(&jarBytes[28]) = 0;
        memcpy(&jarBytes[30], manifestName.data(), manifestName.size());

        // 4. Allocate executable region with cheat artifacts to test Advanced Detections & System Forensics
        void* testArtifacts = VirtualAlloc(nullptr, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!testArtifacts) throw std::runtime_error("VirtualAlloc testArtifacts failed");

        BYTE* artBytes = reinterpret_cast<BYTE*>(testArtifacts);

        // Shellcode signature: 64-bit PEB access (mov rax, gs:[60h])
        const BYTE shellcodePattern[] = { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00 };
        memcpy(&artBytes[0], shellcodePattern, sizeof(shellcodePattern));

        // Multiple jump trampolines (Generic Region Hooking)
        artBytes[100] = 0xE9; *reinterpret_cast<int32_t*>(&artBytes[101]) = 0x200000;
        artBytes[200] = 0xE9; *reinterpret_cast<int32_t*>(&artBytes[201]) = 0x300000;
        artBytes[300] = 0xE9; *reinterpret_cast<int32_t*>(&artBytes[301]) = 0x400000;

        // String signatures in memory
        const std::string testStrings = 
            "Dear ImGui ImGui::CreateContext "
            "org/jnativehook GlobalScreen.registerNativeHook "
            "can_retransform_classes Agent_OnAttach "
            "jnic.obf Java_jnic_ "
            "EntityPlayerSP $isSprinting silentRotation "
            "retransformClasses ClassDefinition "
            "api.keyauth.cc keyauth.cc https://keyauth.cc/api "
            "api.eauth.us.to eauth.us.to https://eauth.cc "
            "bloomclient.fun /api/loader/artifact bloom-session: "
            "dragoniteclient.fun dragoniteclient dragonite-session: "
            "http://127.0.0.1:8080/stage.png http://cheat-server.xyz/payload.png ";
        memcpy(&artBytes[500], testStrings.data(), testStrings.size());

        // 5. Allocate heap page with residual unloaded DLL path
        void* fakeHeap = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fakeHeap) throw std::runtime_error("VirtualAlloc fakeHeap failed");
        const std::string residualPath = "C:\\Users\\Administrator\\AppData\\Local\\Temp\\injected_payload.dll";
        memcpy(fakeHeap, residualPath.data(), residualPath.size());

        // 5b. Allocate executable polyglot PNG region (\x89PNG with embedded PE)
        void* fakePng = VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakePng) throw std::runtime_error("VirtualAlloc fakePng failed");
        BYTE* pngBytes = reinterpret_cast<BYTE*>(fakePng);
        pngBytes[0] = 0x89; pngBytes[1] = 'P'; pngBytes[2] = 'N'; pngBytes[3] = 'G';
        pngBytes[4] = 0x0D; pngBytes[5] = 0x0A; pngBytes[6] = 0x1A; pngBytes[7] = 0x0A;
        auto* pngDos = reinterpret_cast<IMAGE_DOS_HEADER*>(pngBytes + 64);
        pngDos->e_magic = IMAGE_DOS_SIGNATURE;
        pngDos->e_lfanew = 128;
        auto* pngNt = reinterpret_cast<IMAGE_NT_HEADERS*>(pngBytes + 64 + 128);
        pngNt->Signature = IMAGE_NT_SIGNATURE;

        // 5c. Allocate executable direct syscall region (SysWhispers / HellsGate)
        void* fakeSyscall = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakeSyscall) throw std::runtime_error("VirtualAlloc fakeSyscall failed");
        const BYTE directSyscallPattern[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
        memcpy(fakeSyscall, directSyscallPattern, sizeof(directSyscallPattern));

        // 5d. Allocate header-stripped manual-mapped PE region (MZ/PE wiped with zeroes, intact section table)
        void* fakeWipedPe = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakeWipedPe) throw std::runtime_error("VirtualAlloc fakeWipedPe failed");
        memset(fakeWipedPe, 0, 4096);
        auto* sec1 = reinterpret_cast<IMAGE_SECTION_HEADER*>(reinterpret_cast<BYTE*>(fakeWipedPe) + 512);
        memcpy(sec1->Name, ".text\0\0\0", 8);
        sec1->VirtualAddress = 0x1000;
        sec1->Misc.VirtualSize = 0x2000;
        sec1->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE;

        auto* sec2 = reinterpret_cast<IMAGE_SECTION_HEADER*>(reinterpret_cast<BYTE*>(fakeWipedPe) + 512 + sizeof(IMAGE_SECTION_HEADER));
        memcpy(sec2->Name, ".rdata\0\0", 8);
        sec2->VirtualAddress = 0x3000;
        sec2->Misc.VirtualSize = 0x1000;
        sec2->Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA;

        // 5e. Allocate region with sparse/delimited strings and stack-string assembly opcodes
        void* fakeSparseMem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakeSparseMem) throw std::runtime_error("VirtualAlloc fakeSparseMem failed");
        BYTE* sparseBytes = reinterpret_cast<BYTE*>(fakeSparseMem);
        // Delimited string: "T, r, i, g, g, e, r, b, o, t"
        const std::string delimStr = "T, r, i, g, g, e, r, b, o, t";
        memcpy(sparseBytes + 64, delimStr.data(), delimStr.size());

        // Stack-string assembly opcodes constructing "triggerbot" dynamically onto stack:
        // C6 44 24 disp imm8 (mov byte ptr [rsp+disp], imm8)
        BYTE stackOpcodes[] = {
            0xC6, 0x44, 0x24, 0x20, 't',
            0xC6, 0x44, 0x24, 0x21, 'r',
            0xC6, 0x44, 0x24, 0x22, 'i',
            0xC6, 0x44, 0x24, 0x23, 'g',
            0xC6, 0x44, 0x24, 0x24, 'g',
            0xC6, 0x44, 0x24, 0x25, 'e',
            0xC6, 0x44, 0x24, 0x26, 'r',
            0xC6, 0x44, 0x24, 0x27, 'b',
            0xC6, 0x44, 0x24, 0x28, 'o',
            0xC6, 0x44, 0x24, 0x29, 't'
        };
        memcpy(sparseBytes + 256, stackOpcodes, sizeof(stackOpcodes));

        // Benign stack stores in executable memory must not establish obfuscation.
        void* ordinaryStack = VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
        if(!ordinaryStack)throw std::runtime_error("ordinary stack fixture allocation failed");
        memset(ordinaryStack,0,4096);
        const BYTE ordinaryWrites[]={0xC7,0x44,0x24,0x20,1,0,0,0,0xC7,0x44,0x24,0x28,2,0,0,0};
        memcpy(ordinaryStack,ordinaryWrites,sizeof(ordinaryWrites));
        // 5f. Allocate region with raw Java .class bytecode (0xCAFEBABE, Java 21, with cheat token "aimassist" and "defineHiddenClass")
        void* fakeClassBytes = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fakeClassBytes) throw std::runtime_error("VirtualAlloc fakeClassBytes failed");
        BYTE* cls = reinterpret_cast<BYTE*>(fakeClassBytes);
        cls[0] = 0xCA; cls[1] = 0xFE; cls[2] = 0xBA; cls[3] = 0xBE;
        cls[4] = 0x00; cls[5] = 0x00; // minor
        cls[6] = 0x00; cls[7] = 0x41; // major 65 (Java 21)
        cls[8] = 0x00; cls[9] = 0x06; // cpCount 6
        size_t cOff = 10;
        // Entry 1: Utf8 "com/cheat/aimassist/AimAssistModule"
        cls[cOff++] = 1;
        std::string c1 = "com/cheat/aimassist/AimAssistModule";
        cls[cOff++] = 0; cls[cOff++] = static_cast<BYTE>(c1.size());
        memcpy(&cls[cOff], c1.data(), c1.size()); cOff += c1.size();
        // Entry 2: Utf8 "defineHiddenClass"
        cls[cOff++] = 1;
        std::string c2 = "defineHiddenClass";
        cls[cOff++] = 0; cls[cOff++] = static_cast<BYTE>(c2.size());
        memcpy(&cls[cOff], c2.data(), c2.size()); cOff += c2.size();
        // Entry 3: Utf8 "aimassist"
        cls[cOff++] = 1;
        std::string c3 = "aimassist";
        cls[cOff++] = 0; cls[cOff++] = static_cast<BYTE>(c3.size());
        memcpy(&cls[cOff], c3.data(), c3.size()); cOff += c3.size();
        // Entry 4: Utf8 "Code"
        cls[cOff++] = 1;
        std::string c4 = "Code";
        cls[cOff++] = 0; cls[cOff++] = static_cast<BYTE>(c4.size());
        memcpy(&cls[cOff], c4.data(), c4.size()); cOff += c4.size();
        // Entry 5: Utf8 "()V"
        cls[cOff++] = 1;
        std::string c5 = "()V";
        cls[cOff++] = 0; cls[cOff++] = static_cast<BYTE>(c5.size());
        memcpy(&cls[cOff], c5.data(), c5.size()); cOff += c5.size();

        // 5g. Allocate executable region calling JNI_GetCreatedJavaVMs / AttachCurrentThread
        void* fakeJni = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakeJni) throw std::runtime_error("VirtualAlloc fakeJni failed");
        const std::string jniPayload = "JNI_GetCreatedJavaVMs AttachCurrentThread JVM_DefineClass";
        memcpy(fakeJni, jniPayload.data(), jniPayload.size());

        // 5h. Allocate manual-mapped PE where page 0 is PAGE_READONLY and page 1 is PAGE_EXECUTE_READ
        void* fakeReadOnlyHeaderPe = VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fakeReadOnlyHeaderPe) throw std::runtime_error("VirtualAlloc fakeReadOnlyHeaderPe failed");
        auto* roDos = reinterpret_cast<IMAGE_DOS_HEADER*>(fakeReadOnlyHeaderPe);
        roDos->e_magic = IMAGE_DOS_SIGNATURE;
        roDos->e_lfanew = 128;
        auto* roNt = reinterpret_cast<IMAGE_NT_HEADERS*>(reinterpret_cast<BYTE*>(fakeReadOnlyHeaderPe) + 128);
        roNt->Signature = IMAGE_NT_SIGNATURE;
        DWORD oldProtect = 0;
        VirtualProtect(fakeReadOnlyHeaderPe, 4096, PAGE_READONLY, &oldProtect);
        VirtualProtect(reinterpret_cast<BYTE*>(fakeReadOnlyHeaderPe) + 4096, 4096, PAGE_EXECUTE_READ, &oldProtect);

        // 5i. Allocate region with raw Java mapper bytecode (0xCAFEBABE, Java 21, with Unsafe and defineAnonymousClass)
        void* fakeMapperBytes = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fakeMapperBytes) throw std::runtime_error("VirtualAlloc fakeMapperBytes failed");
        BYTE* mapperCls = reinterpret_cast<BYTE*>(fakeMapperBytes);
        mapperCls[0] = 0xCA; mapperCls[1] = 0xFE; mapperCls[2] = 0xBA; mapperCls[3] = 0xBE;
        mapperCls[4] = 0x00; mapperCls[5] = 0x00;
        mapperCls[6] = 0x00; mapperCls[7] = 0x41;
        const std::string mapperPayload = "sun/misc/Unsafe defineAnonymousClass com/cheat/BytecodeMapper";
        memcpy(mapperCls + 32, mapperPayload.data(), mapperPayload.size());

        // 5j. Allocate headerless manual-mapped code section (.text) outside JVM CodeCache with x64 prologues and DLL import strings
        void* fakeHeaderlessText = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakeHeaderlessText) throw std::runtime_error("VirtualAlloc fakeHeaderlessText failed");
        BYTE* textBytes = reinterpret_cast<BYTE*>(fakeHeaderlessText);
        BYTE prologueBlock[] = {
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x90, 0x90, 0xC3,
            0x48, 0x83, 0xEC, 0x28, 0x90, 0x90, 0x90, 0xC3,
            0x55, 0x48, 0x89, 0xE5, 0x90, 0x90, 0x90, 0xC3,
            0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x90, 0xC3,
            0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00, 0xC3
        };
        memcpy(textBytes, prologueBlock, sizeof(prologueBlock));
        const std::string textPayload = "kernel32.dll VirtualProtect LoadLibraryA GetProcAddress jvm.dll";
        memcpy(textBytes + 128, textPayload.data(), textPayload.size());

        // 5k. Allocate PAGE_READWRITE region with polyglot PNG (non-executable fileless DLL with embedded PE)
        void* fakeRwPng = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fakeRwPng) throw std::runtime_error("VirtualAlloc fakeRwPng failed");
        BYTE* rwPngBytes = reinterpret_cast<BYTE*>(fakeRwPng);
        rwPngBytes[0] = 0x89; rwPngBytes[1] = 'P'; rwPngBytes[2] = 'N'; rwPngBytes[3] = 'G';
        rwPngBytes[4] = 0x0D; rwPngBytes[5] = 0x0A; rwPngBytes[6] = 0x1A; rwPngBytes[7] = 0x0A;
        auto* rwDos = reinterpret_cast<IMAGE_DOS_HEADER*>(rwPngBytes + 64);
        rwDos->e_magic = IMAGE_DOS_SIGNATURE;
        rwDos->e_lfanew = 128;
        auto* rwNt = reinterpret_cast<IMAGE_NT_HEADERS*>(rwPngBytes + 64 + 128);
        rwNt->Signature = IMAGE_NT_SIGNATURE;

        // 6. Run CheckMemoryInjections, RunAdvancedDetections, RunSystemForensics, and RunDllForensics
        scanner::CheckMemoryInjections(GetCurrentProcess(), GetCurrentProcessId(), mockRecords, summary, cancel);
        scanner::RunAdvancedDetections(GetCurrentProcess(), GetCurrentProcessId(), summary, cancel);
        scanner::RunSystemForensics(GetCurrentProcess(), GetCurrentProcessId(), summary, cancel);
        scanner::RunDllForensics(GetCurrentProcess(), GetCurrentProcessId(), mockRecords, summary, cancel);

        VirtualFree(fakePe, 0, MEM_RELEASE);
        VirtualFree(fakeJar, 0, MEM_RELEASE);
        VirtualFree(testArtifacts, 0, MEM_RELEASE);
        VirtualFree(fakeHeap, 0, MEM_RELEASE);
        VirtualFree(fakePng, 0, MEM_RELEASE);
        VirtualFree(fakeSyscall, 0, MEM_RELEASE);
        VirtualFree(fakeWipedPe, 0, MEM_RELEASE);
        VirtualFree(fakeSparseMem, 0, MEM_RELEASE);
        VirtualFree(fakeClassBytes, 0, MEM_RELEASE);
        VirtualFree(fakeMapperBytes, 0, MEM_RELEASE);
        VirtualFree(fakeJni, 0, MEM_RELEASE);
        VirtualFree(fakeReadOnlyHeaderPe, 0, MEM_RELEASE);
        VirtualFree(fakeHeaderlessText, 0, MEM_RELEASE);
        VirtualFree(fakeRwPng, 0, MEM_RELEASE);

        // 7. Verify detections
        bool foundUnbackedPe = false;
        bool foundInjectedJar = false;
        bool foundDeletedJar = false;
        bool foundRenamedDll = false;
        bool foundCorrelated = false;
        bool foundManualMap = false;
        bool foundVP = false;
        bool foundRegionHooking = false;
        bool foundShellcode = false;
        bool foundRenderContext = false;
        bool foundJNativeHook = false;
        bool foundJvmInjection = false;
        bool foundJnic = false;
        bool foundCheatT = false;
        bool foundModifications = false;
        bool foundKeyauth = false;
        bool foundEauth = false;
        bool foundBloom = false;
        bool foundDragonite = false;
        bool foundResidualPathContext = false;
        bool foundDisguisedPng = false;
        bool foundDirectSyscall = false;
        bool foundHeaderStrippedPe = false;
        bool foundSparseCheatString = false;
        bool foundStackString = false;
        bool foundClassBytecode = false;
        bool foundBytecodeMapper = false;
        bool foundJniInjection = false;
        bool foundReadOnlyHeaderPe = false;
        bool foundHeaderlessText = false;
        bool foundFilelessPngRw = false;
        bool foundDeletedPng = false;
        bool foundStagerUrl = false;
        bool foundUsnAttach = false;
        bool foundBareClass = false;
        bool foundHiddenClass = false;

        for (const auto& d : summary.detections) {
            if(d.message=="Stack-String Obfuscation in Unbacked Memory")throw std::runtime_error("Stack writes alone promoted to obfuscation");
            if(d.message=="Native export redirects to private/mapped executable memory (review)")throw std::runtime_error("Uncorroborated native route promoted to cheat finding");
            if (d.message.find("Unbacked executable PE image") != std::string::npos) foundUnbackedPe = true;
            if (d.message.find("In-memory JAR archive") != std::string::npos) foundInjectedJar = true;
            if (d.message.find("Deleted .jar file record") != std::string::npos) foundDeletedJar = true;
            if (d.message.find("Renamed .dll file record") != std::string::npos) foundRenamedDll = true;
            if (d.message.find("Journal-correlated injection") != std::string::npos) foundCorrelated = true;
            if (d.message == "Generic ManualMap Injection") foundManualMap = true;
            if (d.message == "Generic VP Cheat") foundVP = true;
            if (d.message == "Generic Region Hooking") foundRegionHooking = true;
            if (d.message == "Generic Shellcode Injection") foundShellcode = true;
            if (d.message == "Generic Cheat Render" || d.message == "Generic Game Cheat Render" || d.message == "Generic UI A")
                throw std::runtime_error("Rendering-library text falsely promoted to cheat/injection finding");
            if (d.message == "Generic Clicker (JNativeHook)") foundJNativeHook = true;
            if (d.message == "Generic JVM/JVMTI Injection") throw std::runtime_error("JVMTI API text alone promoted to injection");
            if (d.message == "Jnic Obfuscator Functions") foundJnic = true;
            if (d.message == "Generic Cheat T") foundCheatT = true;
            if (d.message == "Generic Modifications") foundModifications = true;
            if (d.message == "Keyauth Connection") foundKeyauth = true;
            if (d.message == "eAuth Connection") foundEauth = true;
            if (d.message == "Bloom Client Connection") foundBloom = true;
            if (d.message == "Dragonite Client Connection") foundDragonite = true;
            if (d.message == "Suspicious Unloaded Module" && d.sourceFile == residualPath)
                throw std::runtime_error("Residual path alone falsely reported as a module unload");
            if (d.message.find("Disguised DLL Injection") != std::string::npos) foundDisguisedPng = true;
            if (d.message == "Direct Syscall Evasion (SysWhispers / HellsGate)") foundDirectSyscall = true;
            if (d.message.find("Header-Stripped Manual-Mapped PE") != std::string::npos) foundHeaderStrippedPe = true;
            if (d.message.find("Obfuscated Cheat String (Delimited / Sparse Character Sequence)") != std::string::npos) foundSparseCheatString = true;
            if (d.message.find("Stack-String Obfuscation") != std::string::npos) foundStackString = true;
            if (d.message.find("In-Memory Java Class Injection") != std::string::npos) foundClassBytecode = true;
            if (d.message.find("In-Memory Java Bytecode Mapper") != std::string::npos) foundBytecodeMapper = true;
            if (d.message.find("In-Memory JNI Injection") != std::string::npos) foundJniInjection = true;
            if (d.evidence.find("Headerless manual-mapped DLL code section") != std::string::npos ||
                d.evidence.find("compiled native function prologues") != std::string::npos) {
                foundHeaderlessText = true;
            }
            if (d.address == reinterpret_cast<uintptr_t>(fakeReadOnlyHeaderPe) || d.baseAddress == reinterpret_cast<uintptr_t>(fakeReadOnlyHeaderPe)) {
                foundReadOnlyHeaderPe = true;
            }
            if ((d.message.find("Fileless DLL Injection") != std::string::npos || d.message.find("Disguised DLL Injection") != std::string::npos) &&
                (d.address == reinterpret_cast<uintptr_t>(fakeRwPng) || d.baseAddress == reinterpret_cast<uintptr_t>(fakeRwPng))) {
                foundFilelessPngRw = true;
            }
            if (d.message.find("Deleted .png file record") != std::string::npos) {
                foundDeletedPng = true;
            }
            if (d.message.find("Stager / Payload URL in Memory") != std::string::npos ||
                d.message.find("Remote Payload Stager") != std::string::npos) {
                foundStagerUrl = true;
            }
            if (d.message.find("JVM Dynamic Attach Injection Artifact (USN Journal:") != std::string::npos) {
                foundUsnAttach = true;
            }
            if (d.message.find("Class bytes with client marker (review):") != std::string::npos) {
                foundBareClass = true;
            }
            if (d.message.find("Injected Hidden Class Definition via HotSpot Attach API (defineHiddenClass)") != std::string::npos) {
                foundHiddenClass = true;
            }
        }

        for (const auto& note : summary.notes) {
            if(note.find("Rendering-library text observed")!=std::string::npos)foundRenderContext=true;
            if(note.find("JVM/JVMTI API text observed")!=std::string::npos)foundJvmInjection=true;
            if (note.find("Deleted .jar file record") != std::string::npos) foundDeletedJar = true;
            if (note.find("Renamed .dll file record") != std::string::npos) foundRenamedDll = true;
            if (note.find("Deleted .png file record") != std::string::npos) foundDeletedPng = true;
            if (note.find("USN attach-request filename reference:") != std::string::npos) foundUsnAttach = true;
            if (note.find("In-Memory Java Bytecode Mapper API text") != std::string::npos) foundBytecodeMapper = true;
        }
        for(const auto& finding:summary.detections)
            if(finding.message=="JVM Dynamic Attach Injection Artifact (.attach_pid / javatool)")
                throw std::runtime_error("IPC observer record falsely established agent injection");
        bool foundAttachContext=false;
        for(const auto& note:summary.notes)if(note.find("Attach-request-style filename/observer record seen")!=std::string::npos)foundAttachContext=true;
        if(!foundAttachContext)throw std::runtime_error("Attach observer context lost");
        if (!foundUnbackedPe) throw std::runtime_error("Failed to detect unbacked PE image");
        if (!foundInjectedJar) throw std::runtime_error("Failed to detect in-memory JAR");
        if (!foundDeletedJar) throw std::runtime_error("Failed to process deleted .jar record");
        if (!foundRenamedDll) throw std::runtime_error("Failed to process renamed .dll record");
        if (foundCorrelated) throw std::runtime_error("Unrelated journal history falsely correlated with memory");
        if (!foundManualMap) throw std::runtime_error("Failed to detect Generic ManualMap Injection");
        if (!foundVP) throw std::runtime_error("Failed to detect Generic VP Cheat");
        if (!foundRegionHooking) throw std::runtime_error("Failed to detect Generic Region Hooking");
        if (!foundShellcode) throw std::runtime_error("Failed to detect Generic Shellcode Injection");
        if (!foundRenderContext) throw std::runtime_error("Rendering-library context missing");
        if (!foundJNativeHook) throw std::runtime_error("Failed to detect Generic Clicker (JNativeHook)");
        if (!foundJvmInjection) throw std::runtime_error("JVM/JVMTI API context missing");
        if (!foundJnic) throw std::runtime_error("Failed to detect Jnic Obfuscator Functions");
        if (!foundCheatT) throw std::runtime_error("Failed to detect Generic Cheat T");
        if (!foundModifications) throw std::runtime_error("Failed to detect Generic Modifications");
        if (!foundKeyauth) {
            for(const auto& note:summary.notes)if(note.find("exception")!=std::string::npos||note.starts_with("Running DLL"))std::cerr<<note<<'\n';
            throw std::runtime_error("Failed to detect Keyauth Connection");
        }
        if (!foundEauth) throw std::runtime_error("Failed to detect eAuth Connection");
        if (!foundBloom) throw std::runtime_error("Failed to detect Bloom Client Connection");
        if (!foundDragonite) throw std::runtime_error("Failed to detect Dragonite Client Connection");
        for(const auto& note:summary.notes)
            if(note.find(residualPath)!=std::string::npos&&note.find("not an unload event")!=std::string::npos)foundResidualPathContext=true;
        if (!foundResidualPathContext) throw std::runtime_error("Residual DLL path was not retained as context");
        if (!foundDisguisedPng) throw std::runtime_error("Failed to detect Disguised PNG DLL Injection");
        if (!foundDirectSyscall) throw std::runtime_error("Failed to detect Direct Syscall Evasion");
        if (!foundHeaderStrippedPe) throw std::runtime_error("Failed to detect Header-Stripped Manual-Mapped PE");
        if (!foundSparseCheatString) throw std::runtime_error("Failed to detect Obfuscated Cheat String (Delimited / Sparse Character Sequence)");
        bool ordinaryContext=false;for(const auto& note:summary.notes)
            ordinaryContext|=note.find("stack-write opcode patterns")!=std::string::npos;
        VirtualFree(ordinaryStack,0,MEM_RELEASE);
        if(!ordinaryContext)throw std::runtime_error("Ordinary stack patterns missing from context");
        if (!foundStackString) throw std::runtime_error("Failed to detect Stack-String Obfuscation");
        if (!foundClassBytecode) throw std::runtime_error("Failed to detect In-Memory Java Class Injection");
        if (!foundBytecodeMapper) throw std::runtime_error("Failed to detect In-Memory Java Bytecode Mapper");
        if (!foundJniInjection) throw std::runtime_error("Failed to detect In-Memory JNI Injection");
        if (!foundReadOnlyHeaderPe) throw std::runtime_error("Failed to detect manual-mapped PE with PAGE_READONLY headers");
        if (foundHeaderlessText) throw std::runtime_error("Native prologues were incorrectly promoted to manual-map evidence");
        if (!foundFilelessPngRw) throw std::runtime_error("Failed to detect Fileless PNG DLL Injection in PAGE_READWRITE memory");
        if (!foundDeletedPng) throw std::runtime_error("Failed to process deleted .png record from USN Journal");
        if (!foundStagerUrl) throw std::runtime_error("Failed to detect Stager / Payload URL in Memory");
        if (!foundUsnAttach) throw std::runtime_error("Failed to detect JVM Dynamic Attach from USN Journal record");
        if (!foundBareClass) throw std::runtime_error("Failed to retain class-byte marker review (0xCAFEBABE)");
        if (foundHiddenClass) throw std::runtime_error("IPC name and class text falsely established hidden-class injection");

        scanner::StopAttachWatcher();

        // 7. Test Static Embedded Payload Scanner (.rsrc and PE overlay with nested PE and JAR)
        wchar_t tempPath[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tempPath);
        std::wstring mockExe = std::wstring(tempPath) + L"mock_injector.exe";
        {
            std::vector<BYTE> exeBytes(16384, 0);
            auto* dHdr = reinterpret_cast<IMAGE_DOS_HEADER*>(exeBytes.data());
            dHdr->e_magic = IMAGE_DOS_SIGNATURE; // 'MZ'
            dHdr->e_lfanew = 128;
            auto* ntHdr = reinterpret_cast<IMAGE_NT_HEADERS*>(exeBytes.data() + 128);
            ntHdr->Signature = IMAGE_NT_SIGNATURE;
            ntHdr->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
            ntHdr->FileHeader.NumberOfSections = 2;
            ntHdr->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
            ntHdr->OptionalHeader.Magic = 0x20B; // PE32+
            
            // Section 1: .text
            auto* secText = IMAGE_FIRST_SECTION(ntHdr);
            memcpy(secText->Name, ".text\0\0\0", 8);
            secText->VirtualAddress = 0x1000;
            secText->Misc.VirtualSize = 0x1000;
            secText->PointerToRawData = 512;
            secText->SizeOfRawData = 512;
            secText->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

            // Section 2: .rsrc with embedded DLL
            auto* secRsrc = secText + 1;
            memcpy(secRsrc->Name, ".rsrc\0\0\0", 8);
            secRsrc->VirtualAddress = 0x2000;
            secRsrc->Misc.VirtualSize = 0x1000;
            secRsrc->PointerToRawData = 1024;
            secRsrc->SizeOfRawData = 2048;
            secRsrc->Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA;

            // Embed nested PE image in .rsrc at raw offset 1024 + 64
            size_t nestedPeOff = 1024 + 64;
            auto* subDos = reinterpret_cast<IMAGE_DOS_HEADER*>(exeBytes.data() + nestedPeOff);
            subDos->e_magic = IMAGE_DOS_SIGNATURE;
            subDos->e_lfanew = 128;
            auto* subNt = reinterpret_cast<IMAGE_NT_HEADERS*>(exeBytes.data() + nestedPeOff + 128);
            subNt->Signature = IMAGE_NT_SIGNATURE;
            subNt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
            subNt->FileHeader.NumberOfSections = 1;
            subNt->FileHeader.Characteristics = IMAGE_FILE_DLL;
            subNt->OptionalHeader.Magic = 0x20B;

            // Embed JAR archive in PE Overlay (past 1024 + 2048 = 3072, at offset 4096)
            size_t jarOverlayOff = 4096;
            exeBytes[jarOverlayOff] = 0x50;
            exeBytes[jarOverlayOff + 1] = 0x4B;
            exeBytes[jarOverlayOff + 2] = 0x03;
            exeBytes[jarOverlayOff + 3] = 0x04;
            const std::string entry = "net/cheat/Hook.class";
            *reinterpret_cast<uint16_t*>(&exeBytes[jarOverlayOff + 26]) = static_cast<uint16_t>(entry.size());
            memcpy(&exeBytes[jarOverlayOff + 30], entry.data(), entry.size());

            HANDLE hMock = CreateFileW(mockExe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hMock != INVALID_HANDLE_VALUE) {
                DWORD written = 0;
                WriteFile(hMock, exeBytes.data(), static_cast<DWORD>(exeBytes.size()), &written, nullptr);
                CloseHandle(hMock);
            }
        }

        scanner::EmbeddedScanResult embedTest = scanner::ScanExecutableForEmbeddedPayloads(mockExe);
        DeleteFileW(mockExe.c_str());

        bool foundEmbeddedPe = false;
        bool foundEmbeddedJar = false;
        for (const auto& p : embedTest.payloads) {
            if (p.type.find("Embedded DLL") != std::string::npos && p.location.find(".rsrc") != std::string::npos) {
                foundEmbeddedPe = true;
            }
            if (p.type.find("Embedded JAR") != std::string::npos && p.location.find("Overlay") != std::string::npos) {
                foundEmbeddedJar = true;
            }
        }
        if (!embedTest.found || !foundEmbeddedPe || !foundEmbeddedJar) {
            throw std::runtime_error("Failed to detect embedded PE / JAR payloads in executable .rsrc and overlay");
        }

        std::cout << "PASS independent memory fixtures, class-marker review, contextual journal/IPC history, stable detour reads and signature checks\n";
        return 0;
    } catch (const std::exception& e) {
        scanner::StopAttachWatcher();
        std::cerr << "EXCEPTION: " << e.what() << "\n";
        return 1;
    }
}
