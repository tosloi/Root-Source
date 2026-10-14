#include "scanner/MemoryScanner.hpp"
#include "scanner/SignatureMatcher.hpp"
#include "scanner/UserSignatures.hpp"
#include "scanner/ModScanner.hpp"
#include "scanner/ModuleChecks.hpp"
#include "scanner/FilelessChecks.hpp"
#include "scanner/JournalChecks.hpp"
#include "scanner/AdvancedDetections.hpp"
#include "scanner/SystemForensics.hpp"
#include "scanner/DllForensics.hpp"
#include "scanner/RemoteThreadChecks.hpp"
#include "scanner/MappingChecks.hpp"
#include "scanner/RuntimeJars.hpp"
#include "scanner/KnownClientEvidence.hpp"
#include "scanner/NativeLoaderEvidence.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <functional>
#include <queue>
#include <cctype>
#include <ctime>
#include <iomanip>
#include <intrin.h>
#include <map>
#include <mutex>
#include <sstream>
#include <set>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace scanner {

namespace {

struct CpuInfo {
    int cores;
    int logicalProcessors;
    bool hasSSE2;
    bool hasAVX;
    bool hasAVX2;
    bool hasAVX512;
    size_t cacheSizeL3;
};

CpuInfo DetectCpuInfo() {
    CpuInfo info = {};

    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);
    info.logicalProcessors = sysInfo.dwNumberOfProcessors;

    info.cores = info.logicalProcessors;

    int cpuInfo[4] = {0};
    __cpuid(cpuInfo, 0);
    int maxLeaf = cpuInfo[0];

    if (maxLeaf >= 1) {
        __cpuid(cpuInfo, 1);
        info.hasSSE2 = (cpuInfo[3] & (1 << 26)) != 0;
        info.hasAVX = (cpuInfo[2] & (1 << 28)) != 0;
    }

    if (maxLeaf >= 7) {
        __cpuidex(cpuInfo, 7, 0);
        info.hasAVX2 = (cpuInfo[1] & (1 << 5)) != 0;
        info.hasAVX512 = (cpuInfo[1] & (1 << 16)) != 0;
    }

    if (maxLeaf >= 4) {
        for (int i = 0; i < 4; ++i) {
            __cpuidex(cpuInfo, 4, i);
            int cacheType = (cpuInfo[0] >> 5) & 0x7;
            if (cacheType == 3) {
                int ways = ((cpuInfo[1] >> 22) & 0x3FF) + 1;
                int partitions = ((cpuInfo[1] >> 12) & 0x3FF) + 1;
                int lineSize = (cpuInfo[1] & 0xFFF) + 1;
                int sets = cpuInfo[2] + 1;
                info.cacheSizeL3 = ways * partitions * lineSize * sets;
                break;
            }
        }
    }

    if (info.cacheSizeL3 == 0) {
        info.cacheSizeL3 = 8 * 1024 * 1024;
    }

    return info;
}

} // end anonymous namespace

struct ScanConfig {
    size_t chunkSize;
    int threadCount;
    bool useSIMD;
};

ScanConfig OptimizeScanConfig(const CpuInfo& cpu) {
    ScanConfig config = {};

    size_t optimalChunk = cpu.cacheSizeL3 / 4;
    config.chunkSize = std::clamp(optimalChunk, size_t(256 * 1024), size_t(1 * 1024 * 1024));

    config.threadCount = std::min(cpu.logicalProcessors, cpu.cores * 2);
    config.threadCount = std::clamp(config.threadCount, 1, 4);

    config.useSIMD = cpu.hasAVX2 || cpu.hasAVX || cpu.hasSSE2;

    return config;
}

constexpr SIZE_T kDefaultChunkSize = 16 * 1024 * 1024;

const std::vector<std::string> kRedDetections = {
    // Ghost client domains & endpoints
    "vape.gg", "drip.gg", "entropy.club", "slinky.gg", "dream.rip",
    "astolfo.lgbt", "tenacity.dev", "futureclient.net", "doomsday.fun", "aristois.net", "bloomclient.fun", "dragoniteclient.fun",

    // Ghost client & injection signatures
    "bloomclient.fun", "bloomclient", "bloom-session:", "/api/loader/artifact", "/api/loader/validate",
    "dragoniteclient.fun", "dragoniteclient", "dragonite-session:",
    "javainjector/Injector", "javainjector/PeMapper", "javainjector/PayloadBytes", "javainjector/FnvHash",
    "com/desirable/cc/", "GameRendererGhostHandMixin", "GhostHandHelper", "GhostHandState", "TooltipOverlayRender",
    "pub/vape/", "vape/vape", "com.vape", "vape_v4", "vape_lite", "Vape v4", "Vape Lite",
    "com/vape/core/", "com/vape/module/", "net.minecraft.vape", "vape_loader.dll", "vape.dll",
    "DripLite", "Drip Client", "driplite.cc", "com/drip/lite", "drip/client", "drip.dll", "driplite.dll",
    "keystrokesmod/keystrokesmod", "ravenbplus", "raven-bplus", "raven/module/", "bplus.keystrokes", "ravenxd", "ravenb3", "ravenb4",
    "Slinky Client", "slinky/client", "slinky.dll", "slinky_x64.dll",
    "Entropy Client", "entropy/client", "entropy.dll",
    "dreamclient/", "dream/client", "kura.client", "kura/client", "kura-client",
    "karmanetwork", "karma.rip", "karma/client", "doomsdayclient", "doomsday/client",
    "net/augustus/", "net.augustus.", "Augustus Client",
    "net/novoline/", "net.novoline.", "Novoline Client",
    "net/ccbluex/liquidbounce/", "LiquidBounce Client", "liquidbounce/features/",
    "community/rise/", "net/viamcp/", "Rise Client",
    "astolfo/client", "astolfo/modules/", "Astolfo Client",
    "tenacity/client", "tenacity/modules/", "Tenacity Client",
    "moonclient", "moon/client", "Moon Client",
    "me/deftware/client/", "Aristois Client",
    "net/futureclient/", "Future Client",
    "org/rusherhack/client/", "org.rusherhack.client", "RusherHack",
    "me/oringo/oringoclient/", "OringoClient",
    "fdpclient", "skilledclient", "envyclient", "jello.client", "sigma.client",

    // Disallowed cheat modules / utility
    "SeedCrane", "BaritoneAutoMine", "AutoTotemMacro", "AutoClickerNative", "HitBoxExpander",

    // Reversed ghost client cheat methods & classes (Whoami & variants)
    "ecnereffiDelnAteG", "snoitatoRteG", "noitisoPmorFnoitatoRteG",
    "voFniSi", "delBanesI", "esabPiDisa", "atleDnoitatoR"
};

const std::vector<std::string> kYellowDetections = UserSignatures;

const std::vector<std::string> kFullwidthObfuscatedCheats = {
    "ＡｉｍＡｓｓｉｓｔ", "ＡｕｔｏＣｌｉｃｋｅｒ", "ＡｕｔｏＴｏｔｅｍ",
    "ＫｉｌｌＡｕｒａ", "Ｒｅａｃｈ", "Ｖｅｌｏｃｉｔｙ",
    "Ｖａｐｅ", "Ｄｒｉｐ", "Ｒａｖｅｎ", "Ｓｌｉｎｋｙ",
    // Mathematical alphanumeric double-struck unicode cheat settings (Whoami & variants)
    "\xF0\x9D\x94\xB8\xF0\x9D\x95\x9A\xF0\x9D\x95\x9E", // 𝔸𝕚𝕞 (Aim)
    "\xF0\x9D\x94\xB9\xF0\x9D\x95\xA0\xF0\x9D\x95\xA5", // 𝔹𝕠𝕥 (Bot)
    "\xF0\x9D\x94\xBD\xF0\x9D\x95\x86\xF0\x9D\x95\x8D", // 𝔽𝕆𝕍 (FOV)
    // CESU-8 (Java classfile modified UTF-8 representation of double-struck surrogates)
    "\xED\xA0\xB5\xED\xB4\xB8\xED\xA0\xB5\xED\xB5\x9A\xED\xA0\xB5\xED\xB5\x9E", // CESU-8 𝔸𝕚𝕞
    "\xED\xA0\xB5\xED\xB4\xB9\xED\xA0\xB5\xED\xB5\xA0\xED\xA0\xB5\xED\xB5\xA5", // CESU-8 𝔹𝕠𝕥
    "\xED\xA0\xB5\xED\xB4\xBD\xED\xA0\xB5\xED\xB4\x86\xED\xA0\xB5\xED\xB4\x8D"  // CESU-8 𝔽𝕆𝕍
};

const std::vector<std::string> kJVMInjectionDetections = {
    "-javaagent:", "-agentlib:", "-agentpath:",
    "-xbootclasspath:", "-xbootclasspath/p:", "-xbootclasspath/a:",
    "-djava.system.class.loader=", "--patch-module="
};

const std::vector<std::string> kDNSCacheDetections = {
    "vape.gg", "drip.gg", "entropy.club", "slinky.gg", "dream.rip",
    "astolfo.lgbt", "tenacity.dev", "futureclient.net", "doomsday.fun", "aristois.net",
    "bloomclient.fun", "dragoniteclient.fun"
};

const std::vector<std::string> kWindowsServiceChecks = {
    "SysMain", "PcaSvc", "DPS", "EventLog", "Schedule", "Bam",
    "Dusmsvc", "Appinfo", "CDPSvc", "DcomLaunch", "PlugPlay", "wsearch"
};

const std::vector<std::string> kSystemTamperingDetections = {
    "ScriptBlockLogging", "EnableScriptBlockLogging", "ModuleLogging",
    "EnableModuleLogging", "EnableTranscripting", "Transcription",
    "wevtutil", "Clear-EventLog",
    "AppCompatCache", "ShimCache",
    "ExclusionPath",
    "JumpList", "AutomaticDestinations",
    "Start Menu\\Programs\\Startup"
};

const std::vector<std::string> kNormalScanStrings = [] {
    std::vector<std::string> all = kRedDetections;
    all.insert(all.end(), kYellowDetections.begin(), kYellowDetections.end());
    return all;
}();

const std::vector<std::string> kDeepScanStrings = [] {
    std::vector<std::string> all = kRedDetections;
    all.insert(all.end(), kYellowDetections.begin(), kYellowDetections.end());
    return all;
}();

struct ClientSignatureGroup {
    const char* label;
    std::vector<std::string> signatures;
};

const std::vector<ClientSignatureGroup> kClientSignatureGroups = {
    { "Meteor client class signature", { "meteordevelopment/meteorclient/MeteorClient", "meteordevelopment.meteorclient.MeteorClient" } },
    { "Wurst client class signature", { "net/wurstclient/WurstClient", "net.wurstclient.WurstClient" } },
    { "Vape ghost client signature", { "pub/vape/Vape", "vape/vape", "com/vape/core/Vape", "net.minecraft.vape.Wrapper", "pub.vape.client" } },
    { "Drip Lite client signature", { "com/drip/lite/Drip", "drip/client/Main", "driplite.cc/loader", "drip/client/gui" } },
    { "Raven b+ client signature", { "keystrokesmod/keystrokesmod/RavenBPlus", "ravenbplus/client", "bplus/keystrokes/Raven" } },
    { "Slinky client signature", { "slinky/client/Slinky", "slinky.gg/client", "slinky/client/module" } },
    { "Entropy client signature", { "entropy/client/Entropy", "entropy.club/client", "entropy/modules" } },
    { "Dream client signature", { "dreamclient/client/Dream", "dream.rip/client", "dream/modules" } },
    { "Kura client signature", { "kura/client/Kura", "kura.client.Main", "kura/modules" } },
    { "Karma client signature", { "karma/client/Karma", "karmanetwork/client", "karma/modules" } },
    { "Doomsday client signature", { "doomsday/client/Doomsday", "doomsdayclient/Main" } },
    { "Augustus client signature", { "net/augustus/Augustus", "net.augustus.Augustus", "augustus/modules/Module" } },
    { "Novoline client signature", { "net/novoline/Novoline", "net.novoline.Novoline", "novoline/modules/Module" } },
    { "LiquidBounce client signature", { "net/ccbluex/liquidbounce/LiquidBounce", "liquidbounce/features/module/Module" } },
    { "Rise client signature", { "community/rise/Rise", "net/viamcp/ViaMCP", "rise/modules/Module" } },
    { "Astolfo client signature", { "astolfo/client/Astolfo", "astolfo/modules/Module" } },
    { "Tenacity client signature", { "tenacity/client/Tenacity", "tenacity/modules/Module" } },
    { "Moon client signature", { "moonclient/Moon", "moon/client/Moon" } },
    { "Aristois client signature", { "me/deftware/client/Aristois", "me/deftware/api/Mod" } },
    { "Future client signature", { "net/futureclient/client/Future", "futureclient.net/client" } },
    { "RusherHack client signature", { "org/rusherhack/client/RusherHack", "org.rusherhack.client.RusherHack" } },
    { "Oringo client signature", { "me/oringo/oringoclient/OringoClient", "me.oringo.oringoclient.OringoClient" } },
    { "Whoami ghost client", {
        "me/foksha/whoami/WhoamiClient", "me.foksha.whoami.WhoamiClient"
    }},
    { "Arctic ghost client", {
        "com/arctic/yourmod/YourMod", "com.arctic.yourmod.YourMod",
        "com/arctic/yourmod/client/AimAssistHandler", "com/arctic/yourmod/client/TriggerbotHandler",
        "HitboxExpanderWorldRenderer", "PandoraClientScreen", "TomiClientSession"
    }},
    { "ReachAdjust backdoor", {
        "com/vladmarica/betterpingdisplay/module/combat/ReachAdjust",
        "setExpandHitboxEnabled", "setStaticHitboxEnabled",
        "com/vladmarica/betterpingdisplay/utils/StringCrypter"
    }},
    { "Debugify Modzik backdoor", {
        "dev/isxander/debugify/client/modzik/ModzikSubsystem",
        "dev.isxander.debugify.client.modzik.ModzikSubsystem",
        "dev/isxander/debugify/client/modzik/module/combat/TBot"
    }},
    { "Bloom client signature", {
        "bloomclient.fun", "javainjector/Injector", "javainjector/PeMapper",
        "com/desirable/cc/desirable", "com/desirable/cc/mixin/GameRendererGhostHandMixin",
        "GhostHandHelper", "GhostHandState", "TooltipOverlayRender",
        "com/whisper/rendercore/RenderCoreClient", "com/whisper/rendercore/gui/ModernVisualsGui",
        "com/whisper/bloom/gui/BloomModuleBridge", "com/bloom/lol/bloom",
        "com/bloom/lol/injection/EntryPoint", "com/desirable/cc/injection/EntryPoint",
        "com/desirable/cc/features/_5", "com/bloom/lol/features/_5",
        "com/bloom/lol/gui/BloomModuleBridge", "desirable-cc.mixins.json", "rendercore.mixins.json"
    }},
    { "ElypPvP GUI template signature", {
        "elypvp/client/new gui template", "elypvp/client/new_gui_template",
        "elypvpclient/new gui template", "elypvpclient/new_gui_template"
        , "elypvp\\client\\new gui template", "elypvpclient\\new gui template",
        "modernvisualsgui.java"
    }},
    { "ElypPvP artifact injector signature", {
        "elypvpclient/dll_source/out/notifyicongeneratedaumid",
        "elypvpclient/artifact_server", "elypvpclient/cs-injector",
        "elypvpclient/cs_injector", "nativeinjector.cs", "dll_source/bypass.cs"
        , "elypvpclient\\dll_source\\out\\notifyicongeneratedaumid",
        "elypvpclient\\artifact_server", "elypvpclient\\cs-injector",
        "elypvpclient\\cs_injector", "dll_source\\bypass.cs"
    }},
    { "Bloom client self-destruct signature", {
        "unloadBloom", "requestSelfDestruct", "Unload Bloom",
        "com/desirable/cc/features/_5", "com/bloom/lol/features/_5",
        "com/whisper/bloom/gui/BloomModuleBridge", "ModMenuIntegration.v"
    }},
    { "Dragonite client signature", {
        "dragoniteclient.fun", "dragoniteclient", "dragonite-session:", "com/dragonite"
    }}
};

const std::vector<ClientSignatureGroup> kJavaMethodGroups = {
    { "Cheat Java method: Combat / AimAssist", {
        "applyAimAssist(", "getSmoothAim(", "getRotationToEntity(",
        "getPredictedPosition(", "updateAimAssist(",
        "getHitBoxExpansion(", "applyHitboxes(",
        "getCustomReach(", "overrideReach(", "getMouseOverExtended("
    }},
    { "Cheat Java method: Obfuscated / Reversed AimAssist", {
        "ecnereffiDelnAteG(", "snoitatoRteG(", "noitisoPmorFnoitatoRteG(",
        "voFniSi(", "delBanesI(", "esabPiDisa(", "tnevE2DeredneRerPno(", "tnevEkciTperPno("
    }},
    { "Cheat Java method: Autoclicker / Jitter", {
        "generateClickDelay(", "getRandomDelay(", "getClickJitter(", "applyJitter(",
        "randomJitter("
    }},
    { "Cheat Java method: Movement / W-Tap", {
        "wTap(", "sTap(", "packetFly(", "noSlowdown("
    }},
    { "Cheat Java method: Crystal / Anchor / Totem", {
        "autoCrystalUpdate(", "findCrystalSlot(", "placeCrystal(", "breakCrystal(",
        "autoAnchorUpdate(", "findAnchorSlot(",
        "autoTotemUpdate(", "swapToTotem(", "findTotemSlot("
    }},
    { "Cheat Java method: Self-Destruct / Evasion", {
        "client/selfdestruct(", "selfDestructClient(", "destructClient(", "uninjectClient(",
        "whoami/selfdestruct(", "vape/selfdestruct(", "drip/selfdestruct(",
        "detachAgent(", "restoreBytecode(",
        "wipeStrings(", "removeTransformer(", "destroyHooks(", "unhookAll(",
        "unloadBloom(", "requestSelfDestruct(", "bloom/shutdown(", "desirable/shutdown("
    }},
    { "Injected Java Agent instrumentation method", {
        "agentmain(Ljava/lang/String;Ljava/lang/Instrumentation;)V",
        "appendToSystemClassLoaderSearch(",
        "appendToBootstrapClassLoaderSearch("
    }},
    { "Cheat synthetic lambda method", {
        "lambda$arePeopleAimingAtBlock$", "lambda$findTarget$", "lambda$getHitResult$",
        "lambda$ensureXpInHotbarSlot$", "lambda$dumpInventory$", "lambda$handlePearl$"
    }}
};

const std::unordered_set<std::string> kYellowLookup = [] {
    std::unordered_set<std::string> out;
    for (const auto& s : kYellowDetections) {
        out.insert(s);
    }
    return out;
}();

bool IsReadableProtection(DWORD protect) {
    constexpr DWORD mask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if (protect & PAGE_GUARD) {
        return false;
    }
    return (protect & mask) != 0;
}

bool IsObfuscationSignature(const std::string& low) {
    return low.find("obfuscator") != std::string::npos ||
        low.find("mixin") != std::string::npos ||
        low.find("json") != std::string::npos;
}

struct CompiledSignature {
    std::string original;
    std::string lowered;
    Severity severity;
    char first{0};
};


const std::vector<std::string>& NormalScanStrings() { return kNormalScanStrings; }
const std::vector<std::string>& DeepScanStrings() { return kDeepScanStrings; }

MemoryScanner::MemoryScanner() = default;

MemoryScanner::~MemoryScanner() {
    Cancel();
    if (m_worker.joinable()) {
        m_worker.join();
    }
}

void MemoryScanner::Start(uint32_t pid, const ScanOptions& options, std::string processStartTime) {
    Cancel();
    if (m_worker.joinable()) {
        m_worker.join();
    }

    m_cancel.store(false);
    m_running.store(true);
    m_progress.store(0.0f);
    m_examinedBytes=0; m_plannedBytes=0;
    m_stage.store(Stage::Opening);
    m_lastError.clear();
    m_summary = {};
    m_summary.pid = pid;
    m_summary.processStartTime = std::move(processStartTime);
    m_summary.scanType = "Full";
    m_summary.generatedBy = options.generatedBy;

    m_worker = std::thread(&MemoryScanner::Worker, this, pid, options, m_summary.processStartTime);
}

void MemoryScanner::Cancel() {
    m_cancel.store(true);
}

bool MemoryScanner::IsRunning() const {
    return m_running.load();
}

float MemoryScanner::Progress() const {
    return m_progress.load();
}

const char* MemoryScanner::Status() const {
    switch (m_stage.load()) {
        case Stage::Opening: return "Connecting to Minecraft...";
        case Stage::Preparing: return "Preparing memory regions...";
        case Stage::Reading: {
            thread_local std::string status;
            status="Memory signatures: "+std::to_string(m_examinedBytes.load()/1048576)+" / "+std::to_string(m_plannedBytes.load()/1048576)+" MB";
            return status.c_str();
        }
        case Stage::Fileless: return "Reviewing PowerShell event indicators...";
        case Stage::Combining: return "Collecting scan results...";
        case Stage::Jvm: return "Checking Java launch settings...";
        case Stage::Mods: return "Mod Analyzer: analyzing active mods and decompiling bytecode for cheats...";
        case Stage::Modules: return "Checking DLL changes and related processes...";
        case Stage::Journal: return "Checking USN journal...";
        case Stage::MemoryInjections: return "Checking memory injections...";
        case Stage::Advanced: return "Checking runtime indicators...";
        case Stage::System: return "Checking system indicators...";
        case Stage::Dll: return "Checking DLL evidence...";
        case Stage::Services: return "Checking Windows services...";
        case Stage::Finished: return "Preparing your report...";
    }
    return "Scanning...";
}

const ScanSummary& MemoryScanner::Summary() const {
    return m_summary;
}

std::string MemoryScanner::LastError() const {
    return m_lastError;
}

void MemoryScanner::RegisterDetection(ScanSummary& summary, std::string key, Severity severity, uintptr_t address, uintptr_t baseAddress) {
    for (auto& d : summary.detections) {
        if (d.message == key && d.severity == severity) {
            d.hits += 1;
            if(d.hitAddresses.size()<256) d.hitAddresses.push_back(address);
            if (d.baseAddress == 0) {
                d.baseAddress = baseAddress;
            }
            return;
        }
    }

    Detection d{};
    d.timestamp = NowTimestamp();
    d.message = std::move(key);
    d.severity = severity;
    d.address = address;
    d.baseAddress = baseAddress;
    d.hitAddresses.push_back(address);
    d.hits = 1;
    summary.detections.push_back(std::move(d));
}

static std::string ReadRemoteUnicodeString(HANDLE process, PVOID ustrAddr) {
    struct RemoteUStr {
        USHORT Length;
        USHORT MaximumLength;
        PVOID Buffer;
    };
    RemoteUStr us{};
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, ustrAddr, &us, sizeof(us), &br) || br != sizeof(us) || !us.Buffer || us.Length == 0 || us.Length > 32766 || us.Length % 2)
        return {};
    std::wstring w(static_cast<size_t>(us.Length / sizeof(wchar_t)), L'\0');
    if (!ReadProcessMemory(process, us.Buffer, w.data(), us.Length, &br) || br != us.Length)
        return {};
    int size=WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),nullptr,0,nullptr,nullptr);
    std::string out(size,'\0');
    WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),out.data(),size,nullptr,nullptr);
    return out;
}

static std::string ReadJvmCommandLine(HANDLE process) {
    BOOL wow64=FALSE;
    if (!IsWow64Process(process,&wow64) || wow64) return {};
    using NtQIP_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto NtQIP = reinterpret_cast<NtQIP_t>(
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"));
    if (!NtQIP) return {};

    struct PBI {
        PVOID ExitStatus;
        PVOID PebBaseAddress;
        PVOID AffinityMask;
        PVOID BasePriority;
        PVOID UniqueProcessId;
        PVOID InheritedFromUniqueProcessId;
    };
    PBI pbi{};
    ULONG retLen = 0;
    if (NtQIP(process, 0, &pbi, sizeof(pbi), &retLen) != 0 || !pbi.PebBaseAddress)
        return {};

    PVOID procParams = nullptr;
    SIZE_T br = 0;
    if (!ReadProcessMemory(process,
            reinterpret_cast<BYTE*>(pbi.PebBaseAddress) + 0x20,
            &procParams, sizeof(procParams), &br) || !procParams)
        return {};

    std::string result = ReadRemoteUnicodeString(process,
        reinterpret_cast<BYTE*>(procParams) + 0x70);

    return result;
}

void MemoryScanner::Worker(uint32_t pid, ScanOptions options, std::string processStartTime) {
    (void)processStartTime;

    HANDLE process = nullptr;
    DWORD openError = ERROR_SUCCESS;
    // Launchers can briefly replace javaw during startup or a world reload.
    // Retry the same PID for a short bounded interval before treating it as
    // gone; this also smooths transient access-denied responses while the
    // process token is being initialized.
    for (int attempt = 0; attempt < 3 && !m_cancel.load(); ++attempt) {
        SetLastError(ERROR_SUCCESS);
        process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (process) break;
        openError = GetLastError();
        if (attempt < 2) Sleep(120);
    }
    if (!process) {
        if (openError == ERROR_ACCESS_DENIED) {
            m_lastError = "Access denied opening the Java process. Restart Root as administrator and refresh the process list.";
        } else if (openError == ERROR_INVALID_PARAMETER || openError == ERROR_NOT_FOUND) {
            m_lastError = "The selected Java process ended before scanning started. Refresh the process list and try again.";
        } else {
            m_lastError = "Could not open the selected Java process (Windows error " + std::to_string(openError) + "). Refresh the process list and try again.";
        }
        m_running.store(false);
        return;
    }

    m_stage.store(Stage::Preparing);
    const auto initialJars=DiscoverOpenJars(process,m_cancel);
    const auto initialModules=SnapshotModules(pid);
    const auto initialMappings=CaptureMappedImages(process,m_cancel);
    CpuInfo cpu = DetectCpuInfo();
    ScanConfig config = OptimizeScanConfig(cpu);

    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    uintptr_t address = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t endAddress = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    const auto& signatures = DeepScanStrings();

    std::vector<CompiledSignature> compiled;
    compiled.reserve(signatures.size() + kClientSignatureGroups.size() * 8 +
                     kJavaMethodGroups.size() * 16 + kFullwidthObfuscatedCheats.size() +
                     kJVMInjectionDetections.size() + kDNSCacheDetections.size() +
                     kSystemTamperingDetections.size());

    for (const auto& sig : signatures) {
        Severity sev = Severity::Detect;
        const std::string low = ToLower(sig);
        if (kYellowLookup.find(sig) != kYellowLookup.end()) {
            sev = Severity::Warning;
        } else if (IsObfuscationSignature(low)) {
            sev = Severity::Suspicious;
        } else if (kYellowLookup.find(sig) != kYellowLookup.end()) {
            sev = Severity::Warning;
        } else if (low.find("mixin") != std::string::npos || low.find("json") != std::string::npos) {
            sev = Severity::Suspicious;
        } else if (low.find("injector") != std::string::npos) {
            sev = Severity::Warning;
        }
        if (low.empty()) {
            continue;
        }
        // User request: remove jumpreset flags, knockback flags, and sprintreset flags
        if (low.find("jumpreset") != std::string::npos || low.find("jump_reset") != std::string::npos ||
            low.find("jump r3s3t") != std::string::npos || low.find("sprintreset") != std::string::npos ||
            low.find("sprint_reset") != std::string::npos || low.find("knockback") != std::string::npos ||
            low.find("antikb") != std::string::npos || low.find("kbreduce") != std::string::npos) {
            continue;
        }
        compiled.push_back({sig, low, sev, low[0]});
    }

    for (const auto& group : kClientSignatureGroups) {
        bool isObfuscationGroup = (std::string(group.label).find("Obfuscator") != std::string::npos);
        Severity groupSeverity = isObfuscationGroup ? Severity::Suspicious : Severity::Detect;
        for (const auto& sig : group.signatures) {
            const std::string low = ToLower(sig);
            if (!low.empty()) {
                compiled.push_back({std::string(group.label) + ": " + sig, low, groupSeverity, low[0]});
            }
        }
    }

    for (const auto& group : kJavaMethodGroups) {
        for (const auto& sig : group.signatures) {
            const std::string low = ToLower(sig);
            if (!low.empty()) {
                compiled.push_back({std::string(group.label) + ": " + sig, low, Severity::Detect, low[0]});
            }
        }
    }

    for (const auto& sig : kFullwidthObfuscatedCheats) {
        const std::string low = ToLower(sig);
        if (!low.empty()) {
            compiled.push_back({"Obfuscated cheat string: " + sig, low, Severity::Warning, low[0]});
        }
    }

    for (const auto& sig : kDNSCacheDetections) {
        const std::string low = ToLower(sig);
        if (!low.empty()) {
            compiled.push_back({"Cheat domain indicator: " + sig, low, Severity::Warning, low[0]});
        }
    }

    static const char* const kSparseCheatTokens[] = {
        "triggerbot", "aimassist", "autoclicker", "reach", "hitboxes",
        "selfdestruct", "silentaim", "fastplace", "killaura",
        "cheststealer", "scaffold", "bhop"
    };

    for (const auto* token : kSparseCheatTokens) {
        std::string tok = token;
        
        // 1. comma-space delimited ("t, r, i, g, g, e, r, b, o, t")
        std::string cs;
        for (size_t i = 0; i < tok.size(); ++i) {
            cs += tok[i];
            if (i + 1 < tok.size()) cs += ", ";
        }
        compiled.push_back({"Obfuscated cheat string (delimited / sparse): " + tok, cs, Severity::Detect, cs[0]});

        // 2. comma delimited ("t,r,i,g,g,e,r,b,o,t")
        std::string co;
        for (size_t i = 0; i < tok.size(); ++i) {
            co += tok[i];
            if (i + 1 < tok.size()) co += ",";
        }
        compiled.push_back({"Obfuscated cheat string (delimited / sparse): " + tok, co, Severity::Detect, co[0]});

        // 3. space delimited ("t r i g g e r b o t")
        std::string so;
        for (size_t i = 0; i < tok.size(); ++i) {
            so += tok[i];
            if (i + 1 < tok.size()) so += " ";
        }
        compiled.push_back({"Obfuscated cheat string (delimited / sparse): " + tok, so, Severity::Detect, so[0]});

        // 4. dot delimited ("t.r.i.g.g.e.r.b.o.t")
        std::string dot;
        for (size_t i = 0; i < tok.size(); ++i) {
            dot += tok[i];
            if (i + 1 < tok.size()) dot += ".";
        }
        compiled.push_back({"Obfuscated cheat string (delimited / sparse): " + tok, dot, Severity::Detect, dot[0]});

        // 5. dash delimited ("t-r-i-g-g-e-r-b-o-t")
        std::string dsh;
        for (size_t i = 0; i < tok.size(); ++i) {
            dsh += tok[i];
            if (i + 1 < tok.size()) dsh += "-";
        }
        compiled.push_back({"Obfuscated cheat string (delimited / sparse): " + tok, dsh, Severity::Detect, dsh[0]});

        // 6. pipe delimited ("t|r|i|g|g|e|r|b|o|t")
        std::string pipe;
        for (size_t i = 0; i < tok.size(); ++i) {
            pipe += tok[i];
            if (i + 1 < tok.size()) pipe += "|";
        }
        compiled.push_back({"Obfuscated cheat string (delimited / sparse): " + tok, pipe, Severity::Detect, pipe[0]});

        // 7. UTF-32LE (stride 4: 't\0\0\0r\0\0\0i\0\0\0...')
        std::string u32;
        for (size_t i = 0; i < tok.size(); ++i) {
            u32 += tok[i];
            u32 += '\0';
            u32 += '\0';
            u32 += '\0';
        }
        compiled.push_back({"Obfuscated cheat string (delimited / sparse): " + tok, u32, Severity::Detect, u32[0]});
    }

    struct MemoryRegion {
        uintptr_t baseAddress;
        size_t size;
    };
    std::vector<MemoryRegion> regions;

    double totalBytes = 0.0;
    for (uintptr_t addr = address; addr < endAddress;) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(addr), &info, sizeof(info)) != sizeof(info)) {
            break;
        }
        if (info.State == MEM_COMMIT && IsReadableProtection(info.Protect)) {
            const auto base=reinterpret_cast<uintptr_t>(info.BaseAddress);
            if(!regions.empty() && regions.back().baseAddress+regions.back().size==base)
                regions.back().size+=info.RegionSize;
            else regions.push_back({base, info.RegionSize});
            totalBytes += static_cast<double>(info.RegionSize);
        }
        const auto next=reinterpret_cast<uintptr_t>(info.BaseAddress)+info.RegionSize;
        if(next<=addr) break;
        addr=next;
    }

    if (totalBytes <= 0.0 || regions.empty()) {
        m_summary = ScanSummary{pid, processStartTime, "full"};
        m_summary.generatedBy = options.generatedBy;
        m_lastError="No readable process memory was available.";
        m_running.store(false);
        CloseHandle(process);
        return;
    }

    std::vector<std::thread> threads;
    std::vector<ScanSummary> threadSummaries(config.threadCount, ScanSummary{pid, processStartTime, "full"});
    for (auto& summary : threadSummaries) {
        summary.generatedBy = options.generatedBy;
    }

    std::atomic<double> doneBytes{0.0};

    SignatureMatcher matcher;
    for(size_t i=0;i<compiled.size();++i) matcher.AddAsciiAndUtf16(compiled[i].lowered,static_cast<int>(i));
    matcher.Build();
    std::atomic<size_t> nextRegion{0},readBytes{0},skippedBytes{0};
    auto scanRegion = [&](int threadId) {
        auto& localSummary=threadSummaries[threadId];
        std::vector<char> buffer(config.chunkSize);
        size_t index;
        while((index=nextRegion.fetch_add(1))<regions.size() && !m_cancel.load()) {
            const auto& region=regions[index];
            MEMORY_BASIC_INFORMATION nativePage{};
            const bool nativeCandidate=VirtualQueryEx(process,reinterpret_cast<void*>(region.baseAddress),&nativePage,sizeof(nativePage))==sizeof(nativePage)&&
                nativePage.State==MEM_COMMIT&&nativePage.Type==MEM_PRIVATE&&
                (nativePage.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));
            uintptr_t position=region.baseAddress;
            size_t remaining=region.size;
            std::string tail;
            bool pageMode=false;
            while(remaining && !m_cancel.load()) {
                const size_t pageRemaining=si.dwPageSize-(position%si.dwPageSize);
                const size_t requested=std::min(remaining,pageMode?pageRemaining:config.chunkSize);
                SIZE_T actual=0;
                const BOOL ok=ReadProcessMemory(process,reinterpret_cast<LPCVOID>(position),buffer.data(),requested,&actual);
                size_t advance=0;
                if(actual) {
                    std::string input=tail; input.append(buffer.data(),actual);
                    const uintptr_t inputBase=position-tail.size();
                    if(nativeCandidate) {
                        const auto& code=ObservedNativeLoaderCode();size_t offset=0;
                        while((offset=input.find(code,offset))!=std::string::npos) {
                            uintptr_t allocation{};
                            if(offset+code.size()>tail.size()&&VerifyObservedNativeLoader(process,inputBase+offset,allocation)) {
                                Detection d;d.message="Native loader matching observed Doomsday injection (review)";
                                d.severity=Severity::Suspicious;d.hits=1;d.address=inputBase+offset;d.baseAddress=allocation;
                                d.evidence="Private executable memory matches 256 native-code bytes and 64 allocation-prefix bytes at the same relative offset observed during the controlled Doomsday injection test. Both byte sequences were reread twice and page identity/protection rechecked. This is native-code evidence, independent of client-name strings. The controlled test observed a new thread starting at this code address; this scan alone does not establish a current thread, external writer or general coverage of other versions. Shared loader code may occur in other software; review required.";
                                localSummary.detections.push_back(std::move(d));
                            }
                            ++offset;
                        }
                    }
                    matcher.Search(input,tail.size(),[&](int id,size_t offset) {
                        const std::string& orig = compiled[id].original;
                        if (orig.find("dream") != std::string::npos || orig.find("Dream") != std::string::npos) {
                            if (offset >= 9) {
                                std::string prefix = input.substr(offset - 9, 9);
                                for (auto& c : prefix) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                                if (prefix == "floating_") return;
                            }
                            if (offset >= 6) {
                                std::string prefix = input.substr(offset - 6, 6);
                                for (auto& c : prefix) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                                if (prefix == "music/") return;
                            }
                        }
                        RegisterDetection(localSummary,compiled[id].original,
                            compiled[id].severity,inputBase+offset,region.baseAddress);
                    });
                    tail=input.substr(input.size()-std::min(input.size(),std::max(matcher.maxLength-1,ObservedNativeLoaderCode().size()-1)));
                    advance=actual;readBytes.fetch_add(actual);
                    pageMode=!ok;
                } else if(!pageMode && requested>pageRemaining) {
                    pageMode=true;continue; // Retry the failed large span page by page.
                } else {
                    advance=std::min(remaining,pageRemaining);
                    skippedBytes.fetch_add(advance);tail.clear();pageMode=true;
                }
                position+=advance;remaining-=advance;
                doneBytes.fetch_add(static_cast<double>(advance));
                m_examinedBytes.fetch_add(advance);
                m_progress.store(static_cast<float>(std::clamp(doneBytes.load()/totalBytes*.85,0.0,.85)));
            }
        }
    };

    m_plannedBytes.store(static_cast<size_t>(totalBytes));
    m_stage.store(Stage::Reading);
    for (int t = 0; t < config.threadCount; ++t)
        threads.emplace_back(scanRegion, t);

    for (auto& thread : threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }

    m_stage.store(Stage::Combining);
    ScanSummary finalSummary = threadSummaries[0];
    for (size_t i = 1; i < threadSummaries.size(); ++i) {
        finalSummary.detections.insert(
            finalSummary.detections.end(),
            threadSummaries[i].detections.begin(),
            threadSummaries[i].detections.end()
        );
    }

    {
        m_stage.store(Stage::Jvm);
        std::string cmdLine = ReadJvmCommandLine(process);
        if (!cmdLine.empty()) {
            std::string cmdLineLower = cmdLine;
            for (auto& c : cmdLineLower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

            for (const auto& sig : kJVMInjectionDetections) {
                std::string sigLower = ToLower(sig);
                if (cmdLineLower.find(sigLower) != std::string::npos) {
                    if (sigLower.starts_with("-xbootclasspath") || sigLower.starts_with("-djava.system.class.loader") || sigLower.starts_with("--patch-module")) {
                        RegisterDetection(finalSummary, "JVM Command-Line Hijack: " + sig + " (Runtime class substitution / classloader redirect)", Severity::Detect, 0, 0);
                        continue;
                    }
                    static const char* const kLegitAgents[] = {
                        "authlib-injector", "fabric-loader", "curseforge", "prism",
                        "modrinth", "lunar", "feather", "badlion", "intellij",
                        "jbr", "visualvm", "overwolf", "byte-buddy", "lombok",
                        "appinsights", "launcher", "optifine"
                    };
                    bool isLegit = false;
                    for (const auto* legit : kLegitAgents) {
                        if (cmdLineLower.find(legit) != std::string::npos) {
                            isLegit = true; break;
                        }
                    }

                    if (isLegit) {
                        finalSummary.notes.push_back("Java agent option present: " + sig + " (recognized legitimate launcher/development tool).");
                    } else {
                        RegisterDetection(finalSummary, "Java agent option present: " + sig + " (may be legitimate)", Severity::Warning, 0, 0);
                    }
                }
            }
        } else finalSummary.notes.push_back("Java launch settings unavailable; this check was not completed.");
        if(!m_cancel.load()) {
            m_progress.store(.87f);
            m_stage.store(Stage::Mods);
            try { ScanMods(cmdLine,finalSummary,m_cancel,process,&initialJars); }
            catch(const std::exception&) { finalSummary.notes.push_back("Mod inspection interrupted by an analysis error; coverage is incomplete."); }
        }
    }

    if(!m_cancel.load()) {
        m_progress.store(.93f);
        m_stage.store(Stage::Modules);
        CheckModuleChanges(pid,initialModules,finalSummary,ReadJvmCommandLine);
    }
    if(!m_cancel.load()) {
        m_progress.store(.94f);
        m_stage.store(Stage::Journal);
        auto journalRes = ScanUsnJournal(m_summary.processStartTime, m_cancel);
        for (const auto& note : journalRes.notes) finalSummary.notes.push_back(note);
        if (journalRes.journalTampered) {
            Detection d;
            d.message = "USN Change Journal deleted or disabled (system tampering)";
            d.severity = Severity::Suspicious;
            d.hits = 1;
            d.evidence = "The NTFS USN Change Journal is disabled, in deletion progress, or was recently wiped.";
            finalSummary.detections.push_back(std::move(d));
        }
        if (!m_cancel.load()) {
            m_stage.store(Stage::MemoryInjections); m_progress.store(.944f);
            CheckMemoryInjections(process, pid, journalRes.records, finalSummary, m_cancel);
        }
        if (!m_cancel.load()) {
            m_stage.store(Stage::Advanced); m_progress.store(.948f);
            RunAdvancedDetections(process, pid, finalSummary, m_cancel);
        }
        if (!m_cancel.load()) {
            m_stage.store(Stage::System); m_progress.store(.952f);
            RunSystemForensics(process, pid, finalSummary, m_cancel);
        }
        if (!m_cancel.load()) {
            m_stage.store(Stage::Dll); m_progress.store(.956f);
            RunDllForensics(process, pid, journalRes.records, finalSummary, m_cancel);
            CheckRemoteThreadEvents(process, pid, finalSummary, m_cancel);
            CheckProcessAccessEvents(process, pid, finalSummary, m_cancel);
            CheckInjectionChainEvents(process, pid, finalSummary, m_cancel);
        }
    }
    if(!m_cancel.load()) {
        m_stage.store(Stage::Fileless); m_progress.store(.96f);
        CheckFilelessEvents(finalSummary,m_cancel);
    }
    ReviewMappedImages(process,initialMappings,finalSummary,m_cancel);
    m_stage.store(Stage::Services);
    std::vector<std::string> serviceIssues = CheckWindowsServices();
    for (const auto& issue : serviceIssues) {
        finalSummary.notes.push_back(issue + "; service state alone is not evidence of tampering.");
    }

    finalSummary.bytesPlanned=static_cast<size_t>(totalBytes);
    finalSummary.bytesRead=readBytes.load();
    finalSummary.bytesSkipped=skippedBytes.load();
    finalSummary.signatureCount=compiled.size();
    if(skippedBytes.load()) finalSummary.notes.push_back("Some memory pages were unreadable; results cover only bytes successfully read.");
    finalSummary.notes.push_back("Coverage limits: this scan samples a running process and existing logs. Activity between snapshots, existing-thread execution, and memory-only Java classes may not leave recoverable evidence. No findings does not certify the absence of injection.");
    finalSummary.notes.push_back("User-supplied string matches require review; common method names can occur in legitimate mods. Stored hit addresses are capped at 256 per rule per worker; counts include all occurrences.");
    if(m_cancel.load()) m_lastError="Scan cancelled before completion.";
    else if(!readBytes.load()) m_lastError="No process memory could be read.";
    else if(WaitForSingleObject(process,0)==WAIT_OBJECT_0) m_lastError="Minecraft exited before the scan completed.";
    // Unqualified user strings are observations, never cheat findings on their own.
    for(auto& detection:finalSummary.detections)RetainKnownClientMemoryObservation(detection);
    std::set<std::string> genericMatches;
    std::erase_if(finalSummary.detections,[&](const Detection& detection) {
        if(detection.sourceFile.empty() && kYellowLookup.contains(detection.message)) {
            genericMatches.insert(detection.message);return true;
        }
        return false;
    });
    if(!genericMatches.empty()) {
        std::string note="Informational memory strings (not attributed to a mod and not counted as findings): ";
        for(const auto& value:genericMatches)note+=value+"; ";
        finalSummary.notes.push_back(std::move(note));
    }
    finalSummary.detectCount=finalSummary.warningCount=finalSummary.suspiciousCount=0;
    for(const auto& d:finalSummary.detections) {
        if(d.severity==Severity::Detect)finalSummary.detectCount+=d.hits;
        else if(d.severity==Severity::Warning)finalSummary.warningCount+=d.hits;
        else finalSummary.suspiciousCount+=d.hits;
    }
    m_stage.store(Stage::Finished);
    m_summary = std::move(finalSummary);
    m_progress.store(1.0f);
    m_running.store(false);
    CloseHandle(process);
}

std::string MemoryScanner::NowTimestamp() {
    std::time_t t = std::time(nullptr);
    std::tm local{};
    localtime_s(&local, &t);
    std::ostringstream oss;
    oss << std::setfill('0')
        << std::setw(2) << local.tm_hour << ":"
        << std::setw(2) << local.tm_min << ":"
        << std::setw(2) << local.tm_sec;
    return oss.str();
}

std::string MemoryScanner::ToLower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

std::vector<std::string> MemoryScanner::CheckWindowsServices() {
    std::vector<std::string> stoppedServices;

    SC_HANDLE scManager = OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scManager) {
        stoppedServices.push_back("Windows service checks unavailable (access denied)");
        return stoppedServices;
    }

    for (const auto& serviceName : kWindowsServiceChecks) {
        SC_HANDLE service = OpenServiceA(scManager, serviceName.c_str(), SERVICE_QUERY_STATUS);
        if (service) {
            SERVICE_STATUS status;
            if (QueryServiceStatus(service, &status)) {
                if (status.dwCurrentState != SERVICE_RUNNING) {
                    stoppedServices.push_back(serviceName + " (Service Not Running)");
                }
            }
            CloseServiceHandle(service);
        } else {
            stoppedServices.push_back(serviceName + (GetLastError()==ERROR_SERVICE_DOES_NOT_EXIST?" (Service not installed)":" (Service status unavailable)"));
        }
    }

    CloseServiceHandle(scManager);
    return stoppedServices;
}

} // namespace scanner
