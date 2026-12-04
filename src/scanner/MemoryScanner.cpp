#include "scanner/CapturedHookReview.hpp"
#include "protection/ProtectedString.hpp"
#include "scanner/MemoryScanner.hpp"
#include "scanner/HostEvidenceChecks.hpp"
#include "scanner/PrivateCodeText.hpp"
#include "scanner/SignatureMatcher.hpp"
#include "scanner/UserSignatures.hpp"
#include "scanner/ModScanner.hpp"
#include "scanner/ModuleChecks.hpp"
#include "scanner/FilelessChecks.hpp"
#include "scanner/JournalChecks.hpp"
#include "scanner/AdvancedDetections.hpp"
#include "scanner/SystemForensics.hpp"
#include "scanner/DllForensics.hpp"
#include "scanner/PeSieveReview.hpp"
#include "scanner/RemoteThreadChecks.hpp"
#include "scanner/MappingChecks.hpp"
#include "scanner/RuntimeJars.hpp"
#include "scanner/ArchiveContentHistory.hpp"
#include "scanner/NativeLoaderCapture.hpp"
#include "scanner/KnownClientEvidence.hpp"
#include "scanner/NativeLoaderEvidence.hpp"
#include "scanner/JvmReview.hpp"
#include "scanner/ContextObservations.hpp"
#include "scanner/CallbackRouteChecks.hpp"
#include "scanner/JvmLaunchInputs.hpp"
#include "scanner/MainImageChecks.hpp"
#include "scanner/NativeThreadEntries.hpp"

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

__declspec(noinline) CpuInfo DetectCpuInfo() {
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

__declspec(noinline) ScanConfig OptimizeScanConfig(const CpuInfo& cpu) {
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
    ROOT_STRING("vape.gg"), ROOT_STRING("drip.gg"), ROOT_STRING("entropy.club"), ROOT_STRING("slinky.gg"), ROOT_STRING("dream.rip"),
    ROOT_STRING("astolfo.lgbt"), ROOT_STRING("tenacity.dev"), ROOT_STRING("futureclient.net"), ROOT_STRING("doomsday.fun"), ROOT_STRING("aristois.net"), ROOT_STRING("bloomclient.fun"), ROOT_STRING("dragoniteclient.fun"),

    // Ghost client & injection signatures
    ROOT_STRING("bloomclient.fun"), ROOT_STRING("bloomclient"), ROOT_STRING("bloom-session:"), ROOT_STRING("/api/loader/artifact"), ROOT_STRING("/api/loader/validate"),
    ROOT_STRING("dragoniteclient.fun"), ROOT_STRING("dragoniteclient"), ROOT_STRING("dragonite-session:"),
    ROOT_STRING("javainjector/Injector"), ROOT_STRING("javainjector/PeMapper"), ROOT_STRING("javainjector/PayloadBytes"), ROOT_STRING("javainjector/FnvHash"),
    ROOT_STRING("com/desirable/cc/"), ROOT_STRING("GameRendererGhostHandMixin"), ROOT_STRING("GhostHandHelper"), ROOT_STRING("GhostHandState"), ROOT_STRING("TooltipOverlayRender"),
    ROOT_STRING("pub/vape/"), ROOT_STRING("vape/vape"), ROOT_STRING("com.vape"), ROOT_STRING("vape_v4"), ROOT_STRING("vape_lite"), ROOT_STRING("Vape v4"), ROOT_STRING("Vape Lite"),
    ROOT_STRING("com/vape/core/"), ROOT_STRING("com/vape/module/"), ROOT_STRING("net.minecraft.vape"), ROOT_STRING("vape_loader.dll"), ROOT_STRING("vape.dll"),
    ROOT_STRING("DripLite"), ROOT_STRING("Drip Client"), ROOT_STRING("driplite.cc"), ROOT_STRING("com/drip/lite"), ROOT_STRING("drip/client"), ROOT_STRING("drip.dll"), ROOT_STRING("driplite.dll"),
    ROOT_STRING("keystrokesmod/keystrokesmod"), ROOT_STRING("ravenbplus"), ROOT_STRING("raven-bplus"), ROOT_STRING("raven/module/"), ROOT_STRING("bplus.keystrokes"), ROOT_STRING("ravenxd"), ROOT_STRING("ravenb3"), ROOT_STRING("ravenb4"),
    ROOT_STRING("Slinky Client"), ROOT_STRING("slinky/client"), ROOT_STRING("slinky.dll"), ROOT_STRING("slinky_x64.dll"),
    ROOT_STRING("Entropy Client"), ROOT_STRING("entropy/client"), ROOT_STRING("entropy.dll"),
    ROOT_STRING("dreamclient/"), ROOT_STRING("dream/client"), ROOT_STRING("kura.client"), ROOT_STRING("kura/client"), ROOT_STRING("kura-client"),
    ROOT_STRING("karmanetwork"), ROOT_STRING("karma.rip"), ROOT_STRING("karma/client"), ROOT_STRING("doomsdayclient"), ROOT_STRING("doomsday/client"),
    ROOT_STRING("net/augustus/"), ROOT_STRING("net.augustus."), ROOT_STRING("Augustus Client"),
    ROOT_STRING("net/novoline/"), ROOT_STRING("net.novoline."), ROOT_STRING("Novoline Client"),
    ROOT_STRING("net/ccbluex/liquidbounce/"), ROOT_STRING("LiquidBounce Client"), ROOT_STRING("liquidbounce/features/"),
    ROOT_STRING("community/rise/"), ROOT_STRING("net/viamcp/"), ROOT_STRING("Rise Client"),
    ROOT_STRING("astolfo/client"), ROOT_STRING("astolfo/modules/"), ROOT_STRING("Astolfo Client"),
    ROOT_STRING("tenacity/client"), ROOT_STRING("tenacity/modules/"), ROOT_STRING("Tenacity Client"),
    ROOT_STRING("moonclient"), ROOT_STRING("moon/client"), ROOT_STRING("Moon Client"),
    ROOT_STRING("me/deftware/client/"), ROOT_STRING("Aristois Client"),
    ROOT_STRING("net/futureclient/"), ROOT_STRING("Future Client"),
    ROOT_STRING("org/rusherhack/client/"), ROOT_STRING("org.rusherhack.client"), ROOT_STRING("RusherHack"),
    ROOT_STRING("me/oringo/oringoclient/"), ROOT_STRING("OringoClient"),
    ROOT_STRING("fdpclient"), ROOT_STRING("skilledclient"), ROOT_STRING("envyclient"), ROOT_STRING("jello.client"), ROOT_STRING("sigma.client"),

    // Disallowed cheat modules / utility
    ROOT_STRING("SeedCrane"), ROOT_STRING("BaritoneAutoMine"), ROOT_STRING("AutoTotemMacro"), ROOT_STRING("AutoClickerNative"), ROOT_STRING("HitBoxExpander"),

    // Reversed ghost client cheat methods & classes (Whoami & variants)
    ROOT_STRING("ecnereffiDelnAteG"), ROOT_STRING("snoitatoRteG"), ROOT_STRING("noitisoPmorFnoitatoRteG"),
    ROOT_STRING("voFniSi"), ROOT_STRING("delBanesI"), ROOT_STRING("esabPiDisa"), ROOT_STRING("atleDnoitatoR")
};

const std::vector<std::string> kYellowDetections = UserSignatures;

const std::vector<std::string> kFullwidthObfuscatedCheats = {
    ROOT_STRING("ＡｉｍＡｓｓｉｓｔ"), ROOT_STRING("ＡｕｔｏＣｌｉｃｋｅｒ"), ROOT_STRING("ＡｕｔｏＴｏｔｅｍ"),
    ROOT_STRING("ＫｉｌｌＡｕｒａ"), ROOT_STRING("Ｒｅａｃｈ"), ROOT_STRING("Ｖｅｌｏｃｉｔｙ"),
    ROOT_STRING("Ｖａｐｅ"), ROOT_STRING("Ｄｒｉｐ"), ROOT_STRING("Ｒａｖｅｎ"), ROOT_STRING("Ｓｌｉｎｋｙ"),
    // Mathematical alphanumeric double-struck unicode cheat settings (Whoami & variants)
    ROOT_STRING("\xF0\x9D\x94\xB8\xF0\x9D\x95\x9A\xF0\x9D\x95\x9E"), // 𝔸𝕚𝕞 (Aim)
    ROOT_STRING("\xF0\x9D\x94\xB9\xF0\x9D\x95\xA0\xF0\x9D\x95\xA5"), // 𝔹𝕠𝕥 (Bot)
    ROOT_STRING("\xF0\x9D\x94\xBD\xF0\x9D\x95\x86\xF0\x9D\x95\x8D"), // 𝔽𝕆𝕍 (FOV)
    // CESU-8 (Java classfile modified UTF-8 representation of double-struck surrogates)
    ROOT_STRING("\xED\xA0\xB5\xED\xB4\xB8\xED\xA0\xB5\xED\xB5\x9A\xED\xA0\xB5\xED\xB5\x9E"), // CESU-8 𝔸𝕚𝕞
    ROOT_STRING("\xED\xA0\xB5\xED\xB4\xB9\xED\xA0\xB5\xED\xB5\xA0\xED\xA0\xB5\xED\xB5\xA5"), // CESU-8 𝔹𝕠𝕥
    ROOT_STRING("\xED\xA0\xB5\xED\xB4\xBD\xED\xA0\xB5\xED\xB4\x86\xED\xA0\xB5\xED\xB4\x8D")  // CESU-8 𝔽𝕆𝕍
};

const std::vector<std::string> kJVMInjectionDetections = {
    ROOT_STRING("-javaagent:"), ROOT_STRING("-agentlib:"), ROOT_STRING("-agentpath:"),
    ROOT_STRING("-xbootclasspath:"), ROOT_STRING("-xbootclasspath/p:"), ROOT_STRING("-xbootclasspath/a:"),
    ROOT_STRING("-djava.system.class.loader="), ROOT_STRING("--patch-module=")
};

const std::vector<std::string> kDNSCacheDetections = {
    ROOT_STRING("vape.gg"), ROOT_STRING("drip.gg"), ROOT_STRING("entropy.club"), ROOT_STRING("slinky.gg"), ROOT_STRING("dream.rip"),
    ROOT_STRING("astolfo.lgbt"), ROOT_STRING("tenacity.dev"), ROOT_STRING("futureclient.net"), ROOT_STRING("doomsday.fun"), ROOT_STRING("aristois.net"),
    ROOT_STRING("bloomclient.fun"), ROOT_STRING("dragoniteclient.fun")
};

const std::vector<std::string> kWindowsServiceChecks = {
    ROOT_STRING("SysMain"), ROOT_STRING("PcaSvc"), ROOT_STRING("DPS"), ROOT_STRING("EventLog"), ROOT_STRING("Schedule"), ROOT_STRING("Bam"),
    ROOT_STRING("Dusmsvc"), ROOT_STRING("Appinfo"), ROOT_STRING("CDPSvc"), ROOT_STRING("DcomLaunch"), ROOT_STRING("PlugPlay"), ROOT_STRING("wsearch")
};

const std::vector<std::string> kSystemTamperingDetections = {
    ROOT_STRING("ScriptBlockLogging"), ROOT_STRING("EnableScriptBlockLogging"), ROOT_STRING("ModuleLogging"),
    ROOT_STRING("EnableModuleLogging"), ROOT_STRING("EnableTranscripting"), ROOT_STRING("Transcription"),
    ROOT_STRING("wevtutil"), ROOT_STRING("Clear-EventLog"),
    ROOT_STRING("AppCompatCache"), ROOT_STRING("ShimCache"),
    ROOT_STRING("ExclusionPath"),
    ROOT_STRING("JumpList"), ROOT_STRING("AutomaticDestinations"),
    ROOT_STRING("Start Menu\\Programs\\Startup")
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
    std::string label;
    std::vector<std::string> signatures;
};

__declspec(noinline) std::vector<ClientSignatureGroup> BuildClientSignatureGroups() {
    return {
    { ROOT_STRING("Meteor client class signature"), { ROOT_STRING("meteordevelopment/meteorclient/MeteorClient"), ROOT_STRING("meteordevelopment.meteorclient.MeteorClient") } },
    { ROOT_STRING("Wurst client class signature"), { ROOT_STRING("net/wurstclient/WurstClient"), ROOT_STRING("net.wurstclient.WurstClient") } },
    { ROOT_STRING("Vape ghost client signature"), { ROOT_STRING("pub/vape/Vape"), ROOT_STRING("vape/vape"), ROOT_STRING("com/vape/core/Vape"), ROOT_STRING("net.minecraft.vape.Wrapper"), ROOT_STRING("pub.vape.client") } },
    { ROOT_STRING("Drip Lite client signature"), { ROOT_STRING("com/drip/lite/Drip"), ROOT_STRING("drip/client/Main"), ROOT_STRING("driplite.cc/loader"), ROOT_STRING("drip/client/gui") } },
    { ROOT_STRING("Raven b+ client signature"), { ROOT_STRING("keystrokesmod/keystrokesmod/RavenBPlus"), ROOT_STRING("ravenbplus/client"), ROOT_STRING("bplus/keystrokes/Raven") } },
    { ROOT_STRING("Slinky client signature"), { ROOT_STRING("slinky/client/Slinky"), ROOT_STRING("slinky.gg/client"), ROOT_STRING("slinky/client/module") } },
    { ROOT_STRING("Entropy client signature"), { ROOT_STRING("entropy/client/Entropy"), ROOT_STRING("entropy.club/client"), ROOT_STRING("entropy/modules") } },
    { ROOT_STRING("Dream client signature"), { ROOT_STRING("dreamclient/client/Dream"), ROOT_STRING("dream.rip/client"), ROOT_STRING("dream/modules") } },
    { ROOT_STRING("Kura client signature"), { ROOT_STRING("kura/client/Kura"), ROOT_STRING("kura.client.Main"), ROOT_STRING("kura/modules") } },
    { ROOT_STRING("Karma client signature"), { ROOT_STRING("karma/client/Karma"), ROOT_STRING("karmanetwork/client"), ROOT_STRING("karma/modules") } },
    { ROOT_STRING("Doomsday client signature"), { ROOT_STRING("doomsday/client/Doomsday"), ROOT_STRING("doomsdayclient/Main") } },
    { ROOT_STRING("Augustus client signature"), { ROOT_STRING("net/augustus/Augustus"), ROOT_STRING("net.augustus.Augustus"), ROOT_STRING("augustus/modules/Module") } },
    { ROOT_STRING("Novoline client signature"), { ROOT_STRING("net/novoline/Novoline"), ROOT_STRING("net.novoline.Novoline"), ROOT_STRING("novoline/modules/Module") } },
    { ROOT_STRING("LiquidBounce client signature"), { ROOT_STRING("net/ccbluex/liquidbounce/LiquidBounce"), ROOT_STRING("liquidbounce/features/module/Module") } },
    { ROOT_STRING("Rise client signature"), { ROOT_STRING("community/rise/Rise"), ROOT_STRING("net/viamcp/ViaMCP"), ROOT_STRING("rise/modules/Module") } },
    { ROOT_STRING("Astolfo client signature"), { ROOT_STRING("astolfo/client/Astolfo"), ROOT_STRING("astolfo/modules/Module") } },
    { ROOT_STRING("Tenacity client signature"), { ROOT_STRING("tenacity/client/Tenacity"), ROOT_STRING("tenacity/modules/Module") } },
    { ROOT_STRING("Moon client signature"), { ROOT_STRING("moonclient/Moon"), ROOT_STRING("moon/client/Moon") } },
    { ROOT_STRING("Aristois client signature"), { ROOT_STRING("me/deftware/client/Aristois"), ROOT_STRING("me/deftware/api/Mod") } },
    { ROOT_STRING("Future client signature"), { ROOT_STRING("net/futureclient/client/Future"), ROOT_STRING("futureclient.net/client") } },
    { ROOT_STRING("RusherHack client signature"), { ROOT_STRING("org/rusherhack/client/RusherHack"), ROOT_STRING("org.rusherhack.client.RusherHack") } },
    { ROOT_STRING("Oringo client signature"), { ROOT_STRING("me/oringo/oringoclient/OringoClient"), ROOT_STRING("me.oringo.oringoclient.OringoClient") } },
    { ROOT_STRING("Whoami ghost client"), {
        ROOT_STRING("me/foksha/whoami/WhoamiClient"), ROOT_STRING("me.foksha.whoami.WhoamiClient")
    }},
    { ROOT_STRING("Arctic ghost client"), {
        ROOT_STRING("com/arctic/yourmod/YourMod"), ROOT_STRING("com.arctic.yourmod.YourMod"),
        ROOT_STRING("com/arctic/yourmod/client/AimAssistHandler"), ROOT_STRING("com/arctic/yourmod/client/TriggerbotHandler"),
        ROOT_STRING("HitboxExpanderWorldRenderer"), ROOT_STRING("PandoraClientScreen"), ROOT_STRING("TomiClientSession")
    }},
    { ROOT_STRING("ReachAdjust backdoor"), {
        ROOT_STRING("com/vladmarica/betterpingdisplay/module/combat/ReachAdjust"),
        ROOT_STRING("setExpandHitboxEnabled"), ROOT_STRING("setStaticHitboxEnabled"),
        ROOT_STRING("com/vladmarica/betterpingdisplay/utils/StringCrypter")
    }},
    { ROOT_STRING("Debugify Modzik backdoor"), {
        ROOT_STRING("dev/isxander/debugify/client/modzik/ModzikSubsystem"),
        ROOT_STRING("dev.isxander.debugify.client.modzik.ModzikSubsystem"),
        ROOT_STRING("dev/isxander/debugify/client/modzik/module/combat/TBot")
    }},
    { ROOT_STRING("Bloom client signature"), {
        ROOT_STRING("bloomclient.fun"), ROOT_STRING("javainjector/Injector"), ROOT_STRING("javainjector/PeMapper"),
        ROOT_STRING("com/desirable/cc/desirable"), ROOT_STRING("com/desirable/cc/mixin/GameRendererGhostHandMixin"),
        ROOT_STRING("GhostHandHelper"), ROOT_STRING("GhostHandState"), ROOT_STRING("TooltipOverlayRender"),
        ROOT_STRING("com/whisper/rendercore/RenderCoreClient"), ROOT_STRING("com/whisper/rendercore/gui/ModernVisualsGui"),
        ROOT_STRING("com/whisper/bloom/gui/BloomModuleBridge"), ROOT_STRING("com/bloom/lol/bloom"),
        ROOT_STRING("com/bloom/lol/injection/EntryPoint"), ROOT_STRING("com/desirable/cc/injection/EntryPoint"),
        ROOT_STRING("com/desirable/cc/features/_5"), ROOT_STRING("com/bloom/lol/features/_5"),
        ROOT_STRING("com/bloom/lol/gui/BloomModuleBridge"), ROOT_STRING("desirable-cc.mixins.json"), ROOT_STRING("rendercore.mixins.json")
    }},
    { ROOT_STRING("ElypPvP GUI template signature"), {
        ROOT_STRING("elypvp/client/new gui template"), ROOT_STRING("elypvp/client/new_gui_template"),
        ROOT_STRING("elypvpclient/new gui template"), ROOT_STRING("elypvpclient/new_gui_template")
        , ROOT_STRING("elypvp\\client\\new gui template"), ROOT_STRING("elypvpclient\\new gui template"),
        ROOT_STRING("modernvisualsgui.java")
    }},
    { ROOT_STRING("ElypPvP artifact injector signature"), {
        ROOT_STRING("elypvpclient/dll_source/out/notifyicongeneratedaumid"),
        ROOT_STRING("elypvpclient/artifact_server"), ROOT_STRING("elypvpclient/cs-injector"),
        ROOT_STRING("elypvpclient/cs_injector"), ROOT_STRING("nativeinjector.cs"), ROOT_STRING("dll_source/bypass.cs")
        , ROOT_STRING("elypvpclient\\dll_source\\out\\notifyicongeneratedaumid"),
        ROOT_STRING("elypvpclient\\artifact_server"), ROOT_STRING("elypvpclient\\cs-injector"),
        ROOT_STRING("elypvpclient\\cs_injector"), ROOT_STRING("dll_source\\bypass.cs")
    }},
    { ROOT_STRING("Bloom client self-destruct signature"), {
        ROOT_STRING("unloadBloom"), ROOT_STRING("requestSelfDestruct"), ROOT_STRING("Unload Bloom"),
        ROOT_STRING("com/desirable/cc/features/_5"), ROOT_STRING("com/bloom/lol/features/_5"),
        ROOT_STRING("com/whisper/bloom/gui/BloomModuleBridge"), ROOT_STRING("ModMenuIntegration.v")
    }},
    { ROOT_STRING("Dragonite client signature"), {
        ROOT_STRING("dragoniteclient.fun"), ROOT_STRING("dragoniteclient"), ROOT_STRING("dragonite-session:"), ROOT_STRING("com/dragonite"),
        ROOT_STRING("dragonite-device-key-check"), ROOT_STRING("Dragonite Loader")
    }}
};
}
const std::vector<ClientSignatureGroup> kClientSignatureGroups = BuildClientSignatureGroups();

const std::vector<ClientSignatureGroup> kJavaMethodGroups = {
    { ROOT_STRING("Cheat Java method: Combat / AimAssist"), {
        ROOT_STRING("applyAimAssist("), ROOT_STRING("getSmoothAim("), ROOT_STRING("getRotationToEntity("),
        ROOT_STRING("getPredictedPosition("), ROOT_STRING("updateAimAssist("),
        ROOT_STRING("getHitBoxExpansion("), ROOT_STRING("applyHitboxes("),
        ROOT_STRING("getCustomReach("), ROOT_STRING("overrideReach("), ROOT_STRING("getMouseOverExtended(")
    }},
    { ROOT_STRING("Cheat Java method: Obfuscated / Reversed AimAssist"), {
        ROOT_STRING("ecnereffiDelnAteG("), ROOT_STRING("snoitatoRteG("), ROOT_STRING("noitisoPmorFnoitatoRteG("),
        ROOT_STRING("voFniSi("), ROOT_STRING("delBanesI("), ROOT_STRING("esabPiDisa("), ROOT_STRING("tnevE2DeredneRerPno("), ROOT_STRING("tnevEkciTperPno(")
    }},
    { ROOT_STRING("Cheat Java method: Autoclicker / Jitter"), {
        ROOT_STRING("generateClickDelay("), ROOT_STRING("getRandomDelay("), ROOT_STRING("getClickJitter("), ROOT_STRING("applyJitter("),
        ROOT_STRING("randomJitter(")
    }},
    { ROOT_STRING("Cheat Java method: Movement / W-Tap"), {
        ROOT_STRING("wTap("), ROOT_STRING("sTap("), ROOT_STRING("packetFly("), ROOT_STRING("noSlowdown(")
    }},
    { ROOT_STRING("Cheat Java method: Crystal / Anchor / Totem"), {
        ROOT_STRING("autoCrystalUpdate("), ROOT_STRING("findCrystalSlot("), ROOT_STRING("placeCrystal("), ROOT_STRING("breakCrystal("),
        ROOT_STRING("autoAnchorUpdate("), ROOT_STRING("findAnchorSlot("),
        ROOT_STRING("autoTotemUpdate("), ROOT_STRING("swapToTotem("), ROOT_STRING("findTotemSlot(")
    }},
    { ROOT_STRING("Cheat Java method: Self-Destruct / Evasion"), {
        ROOT_STRING("client/selfdestruct("), ROOT_STRING("selfDestructClient("), ROOT_STRING("destructClient("), ROOT_STRING("uninjectClient("),
        ROOT_STRING("whoami/selfdestruct("), ROOT_STRING("vape/selfdestruct("), ROOT_STRING("drip/selfdestruct("),
        ROOT_STRING("detachAgent("), ROOT_STRING("restoreBytecode("),
        ROOT_STRING("wipeStrings("), ROOT_STRING("removeTransformer("), ROOT_STRING("destroyHooks("), ROOT_STRING("unhookAll("),
        ROOT_STRING("unloadBloom("), ROOT_STRING("requestSelfDestruct("), ROOT_STRING("bloom/shutdown("), ROOT_STRING("desirable/shutdown(")
    }},
    { ROOT_STRING("Injected Java Agent instrumentation method"), {
        ROOT_STRING("agentmain(Ljava/lang/String;Ljava/lang/Instrumentation;)V"),
        ROOT_STRING("appendToSystemClassLoaderSearch("),
        ROOT_STRING("appendToBootstrapClassLoaderSearch(")
    }},
    { ROOT_STRING("Cheat synthetic lambda method"), {
        ROOT_STRING("lambda$arePeopleAimingAtBlock$"), ROOT_STRING("lambda$findTarget$"), ROOT_STRING("lambda$getHitResult$"),
        ROOT_STRING("lambda$ensureXpInHotbarSlot$"), ROOT_STRING("lambda$dumpInventory$"), ROOT_STRING("lambda$handlePearl$")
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

Detection& MemoryScanner::RegisterDetection(ScanSummary& summary, std::string key, Severity severity, uintptr_t address, uintptr_t baseAddress) {
    for (auto& d : summary.detections) {
        if (d.message == key && d.severity == severity) {
            d.hits += 1;
            if(d.hitAddresses.size()<256) d.hitAddresses.push_back(address);
            if (d.baseAddress == 0) {
                d.baseAddress = baseAddress;
            }
            return d;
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
    return summary.detections.back();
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

__declspec(noinline) void ReviewObservedNativeLoaderChunk(HANDLE process, const std::string& input, size_t tailSize, uintptr_t inputBase, ScanSummary& localSummary) {
    const auto& code=ObservedNativeLoaderCode();size_t offset=0;
    while((offset=input.find(code,offset))!=std::string::npos) {
        uintptr_t allocation{};
        if(offset+code.size()>tailSize&&VerifyObservedNativeLoader(process,inputBase+offset,allocation)) {
            Detection d;d.message="Native loader matching observed Doomsday injection (review)";
            d.severity=Severity::Suspicious;d.hits=1;d.address=inputBase+offset;d.baseAddress=allocation;
            d.evidence="Private executable memory matches 256 native-code bytes and 64 allocation-prefix bytes at the same relative offset observed during the controlled Doomsday injection test. Both byte sequences were reread twice and page identity/protection rechecked. This is native-code evidence, independent of client-name strings. The controlled test observed a new thread starting at this code address; this scan alone does not establish a current thread, external writer or general coverage of other versions. Shared loader code may occur in other software; review required.";
            localSummary.detections.push_back(std::move(d));
        }
        ++offset;
    }
}

__declspec(noinline) bool FilterInformationalMemoryObservation(ScanSummary& summary, std::set<std::string>& genericMatches, const Detection& detection) {
    if(RecordNameOnlyModMemory(summary,detection))return true;
    if(SparseMemoryTextOnly(detection)){
        RecordContextObservation(summary,detection.message+" at "+std::to_string(detection.address)+
            "; "+std::to_string(detection.hits)+" memory byte matches. Delimited/encoded text alone does not validate a loaded class, active feature or injection");
        return true;
    }
    if(detection.sourceFile.empty() && kYellowLookup.contains(detection.message)) {
        genericMatches.insert(detection.message);return true;
    }
    return false;
}

__declspec(noinline) void MemoryScanner::Worker(uint32_t pid, ScanOptions options, std::string processStartTime) {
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
    const auto initialArchiveContent=CaptureArchiveContent(process,initialJars,m_cancel);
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
                        ReviewObservedNativeLoaderChunk(process,input,tail.size(),inputBase,localSummary);
                    }
                    matcher.Search(input,tail.size(),[&](int id,size_t offset,size_t matchLength) {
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
                        auto& recorded=RegisterDetection(localSummary,compiled[id].original,
                            compiled[id].severity,inputBase+offset,region.baseAddress);
#ifdef ROOT_TECHNICAL_REPORT
                        if(recorded.memoryMatches.size()<64){
                            const auto capture=std::min<size_t>(128,std::min(matchLength,input.size()-offset));
                            const char* digits="0123456789ABCDEF";std::string hex;hex.reserve(capture*3);
                            for(size_t n=0;n<capture;++n){const auto b=static_cast<unsigned char>(input[offset+n]);if(n)hex+=' ';hex+=digits[b>>4];hex+=digits[b&15];}
                            recorded.memoryMatches.push_back({inputBase+offset,compiled[id].lowered,std::move(hex),matchLength});
                        }
#endif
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
        if(cmdLine.empty()) finalSummary.notes.push_back("Java launch settings unavailable; startup review incomplete.");
        ReviewJvmRuntime(process,cmdLine,finalSummary,m_cancel);
        const auto launchInputs=CollectJvmLaunchInputs(process,cmdLine,m_cancel);
        finalSummary.notes.insert(finalSummary.notes.end(),launchInputs.notes.begin(),launchInputs.notes.end());
        finalSummary.detections.insert(finalSummary.detections.end(),launchInputs.findings.begin(),launchInputs.findings.end());
        if(!m_cancel.load()) {
            m_progress.store(.87f);
            m_stage.store(Stage::Mods);
            try { ScanMods(cmdLine,finalSummary,m_cancel,process,&initialJars,&launchInputs.archives);
                ReviewArchiveContent(process,initialArchiveContent,finalSummary,m_cancel); }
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
            ReviewNativeLoaderCapture(process,finalSummary,m_cancel);
            if (!m_cancel.load()) ReviewCapturedHookComponent(process, finalSummary, m_cancel);
            if (!m_cancel.load()) ReviewNativeMemory(process, finalSummary, m_cancel);
            CheckRemoteThreadEvents(process, pid, finalSummary, m_cancel);
            CheckProcessAccessEvents(process, pid, finalSummary, m_cancel);
            CheckInjectionChainEvents(process, pid, finalSummary, m_cancel);
        }
    }
    if(!m_cancel.load()) {
        m_stage.store(Stage::System); m_progress.store(.96f);
        CheckCodeIntegrityEvents(finalSummary,m_cancel);
        CheckSysmonDriverLoads(finalSummary,m_cancel);
        CheckExecutionHistoryHealth(finalSummary,m_cancel);
        CheckToolProcesses(pid,finalSummary,m_cancel);
        CheckDnsCacheIndicators(finalSummary,m_cancel);
        CheckKnownNativeModules(pid,finalSummary,m_cancel);
        m_stage.store(Stage::Fileless); m_progress.store(.965f);
        CheckFilelessEvents(finalSummary,m_cancel);
    }
    ReviewMappedImages(process,initialMappings,finalSummary,m_cancel);
    if(!m_cancel.load())ReviewCallbackRoutes(process,finalSummary,m_cancel);
    if(!m_cancel.load())ReviewMainImageIdentity(process,finalSummary,m_cancel);
    if(!m_cancel.load())ReviewNativeThreadEntries(process,finalSummary,m_cancel);
    if(!m_cancel.load()) ReviewSupportingHistory(finalSummary,m_cancel);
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
    ReviewClientTextInPrivateCode(process,finalSummary,[](const Detection& d){return SparseMemoryTextOnly(d);});
    std::erase_if(finalSummary.detections,[&](const Detection& detection) {
        const bool filtered=FilterInformationalMemoryObservation(finalSummary,genericMatches,detection);
#ifdef ROOT_TECHNICAL_REPORT
        if(filtered)finalSummary.technicalObservations.push_back(detection);
#endif
        return filtered;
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

__declspec(noinline) std::string MemoryScanner::ToLower(std::string value) {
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
