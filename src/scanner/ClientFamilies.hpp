#pragma once
#include "protection/ProtectedString.hpp"
#include "scanner/MemoryScanner.hpp"
#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <vector>
namespace scanner {
// Identity rules for named Minecraft hack/ghost clients. Package prefixes are
// compared with parsed class internal names, superclasses and mixin packages;
// mod identifiers with parsed metadata values. Archive filenames, folder names
// and free text are never used here, so renaming a JAR neither hides nor
// creates a match. Prefixes come from the clients' public package layouts.
struct ClientFamily {
    const char* name;
    Severity severity;
    std::vector<std::string_view> packages;  // internal names, '/' separated, ending in '/'
    std::vector<std::string_view> modIds;    // fabric/quilt/forge mod ids, exact
    std::vector<std::string_view> runtime;   // memory strings; empty when MemoryScanner already covers the client
    std::vector<std::string_view> domains;   // official sites, for DNS cache and memory review
    std::vector<std::string_view> mixinConfigs; // exact root-level *.mixins.json names the client ships
};

inline const std::vector<ClientFamily>& ClientFamilies() {
    static const std::vector<ClientFamily> families = {
        {ROOT_CSTR("Meteor Client"),Severity::Detect,{ROOT_CSTR("meteordevelopment/meteorclient/")},{ROOT_CSTR("meteor-client")},{},{ROOT_CSTR("meteorclient.com")},
            {ROOT_CSTR("meteor-client.mixins.json"),ROOT_CSTR("meteor-client-baritone.mixins.json"),ROOT_CSTR("meteor-client-indigo.mixins.json"),ROOT_CSTR("meteor-client-sodium.mixins.json"),ROOT_CSTR("meteor-client-lithium.mixins.json")}},
        {ROOT_CSTR("Meteor Rejects"),Severity::Detect,{ROOT_CSTR("anticope/rejects/")},{ROOT_CSTR("meteor-rejects")},{ROOT_CSTR("anticope/rejects/")},{}},
        {ROOT_CSTR("BlackOut"),Severity::Detect,{ROOT_CSTR("kassuk/addon/blackout/")},{},{ROOT_CSTR("kassuk/addon/blackout/")},{}},
        {ROOT_CSTR("MatHax"),Severity::Detect,{ROOT_CSTR("xyz/mathax/")},{ROOT_CSTR("mathax")},{ROOT_CSTR("xyz/mathax/")},{}},
        {ROOT_CSTR("Wurst Client"),Severity::Detect,{ROOT_CSTR("net/wurstclient/")},{ROOT_CSTR("wurst")},{},{ROOT_CSTR("wurstclient.net")},{ROOT_CSTR("wurst.mixins.json")}},
        {ROOT_CSTR("Wurst+"),Severity::Detect,{ROOT_CSTR("me/travis/wurstplus/"),ROOT_CSTR("me/travis/wurstplusthree/")},{},{ROOT_CSTR("me/travis/wurstplus")},{}},
        {ROOT_CSTR("LiquidBounce"),Severity::Detect,{ROOT_CSTR("net/ccbluex/liquidbounce/")},{ROOT_CSTR("liquidbounce")},{},{ROOT_CSTR("liquidbounce.net")},{ROOT_CSTR("liquidbounce.mixins.json")}},
        {ROOT_CSTR("Aristois"),Severity::Detect,{ROOT_CSTR("me/deftware/aristois/"),ROOT_CSTR("me/deftware/client/framework/")},{ROOT_CSTR("aristois")},{ROOT_CSTR("me/deftware/aristois/")},{}},
        {ROOT_CSTR("ThunderHack"),Severity::Detect,{ROOT_CSTR("thunder/hack/")},{ROOT_CSTR("thunderhack")},{ROOT_CSTR("thunder/hack/")},{}},
        {ROOT_CSTR("Shoreline"),Severity::Detect,{ROOT_CSTR("net/shoreline/client/")},{ROOT_CSTR("shoreline")},{ROOT_CSTR("net/shoreline/client/")},{}},
        {ROOT_CSTR("BleachHack"),Severity::Detect,{ROOT_CSTR("org/bleachhack/"),ROOT_CSTR("bleach/hack/")},{ROOT_CSTR("bleachhack")},{ROOT_CSTR("org/bleachhack/"),ROOT_CSTR("bleach/hack/")},{}},
        {ROOT_CSTR("Coffee Client"),Severity::Detect,{ROOT_CSTR("coffee/client/")},{},{ROOT_CSTR("coffee/client/")},{}},
        {ROOT_CSTR("ClickCrystals"),Severity::Detect,{ROOT_CSTR("io/github/itzispyder/clickcrystals/")},{ROOT_CSTR("clickcrystals")},{ROOT_CSTR("io/github/itzispyder/clickcrystals/")},{},{ROOT_CSTR("clickcrystals.mixins.json")}},
        {ROOT_CSTR("Argon"),Severity::Detect,{ROOT_CSTR("dev/lvstrng/argon/")},{},{ROOT_CSTR("dev/lvstrng/argon/")},{}},
        {ROOT_CSTR("Krypton"),Severity::Detect,{ROOT_CSTR("dev/krypton/"),ROOT_CSTR("skid/krypton/")},{},{ROOT_CSTR("dev/krypton/"),ROOT_CSTR("skid/krypton/")},{}},
        {ROOT_CSTR("Boze"),Severity::Detect,{ROOT_CSTR("dev/boze/client/")},{},{ROOT_CSTR("dev/boze/client/")},{}},
        {ROOT_CSTR("Future Client"),Severity::Detect,{ROOT_CSTR("net/futureclient/")},{},{},{ROOT_CSTR("futureclient.net")}},
        {ROOT_CSTR("RusherHack"),Severity::Detect,{ROOT_CSTR("org/rusherhack/")},{},{},{ROOT_CSTR("rusherhack.org")}},
        {ROOT_CSTR("Phobos"),Severity::Detect,{ROOT_CSTR("me/earth/phobos/")},{},{ROOT_CSTR("me/earth/phobos/")},{}},
        {ROOT_CSTR("3arthh4ck"),Severity::Detect,{ROOT_CSTR("me/earth/earthhack/")},{},{ROOT_CSTR("me/earth/earthhack/")},{}},
        {ROOT_CSTR("KAMI"),Severity::Detect,{ROOT_CSTR("me/zeroeightsix/kami/"),ROOT_CSTR("org/kamiblue/client/")},{},{ROOT_CSTR("me/zeroeightsix/kami/"),ROOT_CSTR("org/kamiblue/client/")},{}},
        {ROOT_CSTR("Lambda"),Severity::Detect,{ROOT_CSTR("com/lambda/client/")},{},{ROOT_CSTR("com/lambda/client/")},{}},
        {ROOT_CSTR("SalHack"),Severity::Detect,{ROOT_CSTR("me/ionar/salhack/")},{},{ROOT_CSTR("me/ionar/salhack/")},{}},
        {ROOT_CSTR("ForgeHax"),Severity::Detect,{ROOT_CSTR("com/matt/forgehax/"),ROOT_CSTR("dev/fiki/forgehax/")},{},{ROOT_CSTR("com/matt/forgehax/"),ROOT_CSTR("dev/fiki/forgehax/")},{}},
        {ROOT_CSTR("Ares"),Severity::Detect,{ROOT_CSTR("dev/tigr/ares/")},{},{ROOT_CSTR("dev/tigr/ares/")},{}},
        {ROOT_CSTR("Oringo Client"),Severity::Detect,{ROOT_CSTR("me/oringo/oringoclient/")},{},{},{}},
        {ROOT_CSTR("Augustus"),Severity::Detect,{ROOT_CSTR("net/augustus/")},{},{},{}},
        {ROOT_CSTR("Novoline"),Severity::Detect,{ROOT_CSTR("net/novoline/")},{},{},{}},
        {ROOT_CSTR("Vape"),Severity::Detect,{ROOT_CSTR("pub/vape/"),ROOT_CSTR("com/vape/")},{},{},{ROOT_CSTR("vape.gg")}},
        {ROOT_CSTR("Impact"),Severity::Detect,{},{},{},{ROOT_CSTR("impactclient.net")}},
        {ROOT_CSTR("Inertia"),Severity::Detect,{},{},{},{ROOT_CSTR("inertiaclient.com")}},
        {ROOT_CSTR("Prestige"),Severity::Detect,{},{},{},{ROOT_CSTR("prestigeclient.net")}},
        {ROOT_CSTR("Doomsday"),Severity::Detect,{},{},{},{ROOT_CSTR("doomsdayclient.com"),ROOT_CSTR("doomsday.fun")}},
        // Automation tools: bannable on most PvP servers, but not combat cheats.
        {ROOT_CSTR("Baritone"),Severity::Warning,{ROOT_CSTR("baritone/")},{ROOT_CSTR("baritone"),ROOT_CSTR("baritone-meteor")},{ROOT_CSTR("baritone/api/BaritoneAPI")},{}},
        {ROOT_CSTR("SeedCracker"),Severity::Warning,{ROOT_CSTR("kaptainwutax/seedcracker")},{ROOT_CSTR("seedcrackerx")},{ROOT_CSTR("kaptainwutax/seedcracker")},{}},
    };
    return families;
}

// Root-level mixin config of a named client ("wurst.mixins.json"). Nested paths never match,
// so a library that bundles a config under another folder is not flagged.
inline const ClientFamily* MatchClientMixinConfig(std::string_view entry) {
    if(entry.empty()||entry.find('/')!=std::string_view::npos||entry.find('\\')!=std::string_view::npos)return nullptr;
    for(const auto& family:ClientFamilies())
        for(const auto name:family.mixinConfigs)if(entry==name)return &family;
    return nullptr;
}

// Cheat sites without a separate family entry. Exact host or subdomain only.
inline const std::vector<std::string_view>& CheatDomains() {
    static const std::vector<std::string_view> domains = [] {
        std::vector<std::string_view> all = {ROOT_CSTR("drip.gg"),ROOT_CSTR("entropy.club"),ROOT_CSTR("slinky.gg"),ROOT_CSTR("dream.rip"),ROOT_CSTR("astolfo.lgbt"),
            ROOT_CSTR("tenacity.dev"),ROOT_CSTR("aristois.net"),ROOT_CSTR("bloomclient.fun"),ROOT_CSTR("dragoniteclient.fun"),ROOT_CSTR("intent.store")};
        for(const auto& family:ClientFamilies())all.insert(all.end(),family.domains.begin(),family.domains.end());
        return all;
    }();
    return domains;
}

struct ClientMatch { const ClientFamily* family{}; std::string_view prefix; };

// `name` is an internal name such as net/wurstclient/WurstClient. Dotted
// names are accepted so mixin "package" values can be checked the same way.
inline ClientMatch MatchClientPackage(std::string_view name) {
    if(name.empty()||name.size()>4096)return {};
    std::string internal(name);std::replace(internal.begin(),internal.end(),'.','/');
    if(!internal.ends_with('/'))internal+='/';
    for(const auto& family:ClientFamilies())
        for(const auto prefix:family.packages)
            if(internal.starts_with(prefix))return {&family,prefix};
    return {};
}
inline const ClientFamily* MatchClientModId(std::string_view id) {
    for(const auto& family:ClientFamilies())
        for(const auto value:family.modIds)if(id==value)return &family;
    return nullptr;
}
inline const ClientFamily* MatchCheatDomain(std::string host) {
    for(auto& c:host)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    while(!host.empty()&&host.back()=='.')host.pop_back();
    for(const auto& family:ClientFamilies())
        for(const auto domain:family.domains)
            if(host==domain||(host.size()>domain.size()&&host.ends_with(domain)&&host[host.size()-domain.size()-1]=='.'))return &family;
    return nullptr;
}
inline bool IsCheatDomain(std::string host) {
    for(auto& c:host)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    while(!host.empty()&&host.back()=='.')host.pop_back();
    for(const auto domain:CheatDomains())
        if(host==domain||(host.size()>domain.size()&&host.ends_with(domain)&&host[host.size()-domain.size()-1]=='.'))return true;
    return false;
}

// Bounded metadata reads for fabric.mod.json, quilt.mod.json, *.mixins.json
// and mods.toml. Values are returned verbatim; no JSON is evaluated.
inline std::vector<std::string> MetadataValues(std::string_view text,std::string_view key) {
    std::vector<std::string> out;
    const std::string quoted=ROOT_CSTR("\"")+std::string(key)+ROOT_CSTR("\"");
    for(size_t at=text.find(quoted);at!=text.npos&&out.size()<16;at=text.find(quoted,at+1)) {
        size_t i=at+quoted.size();
        while(i<text.size()&&(text[i]==' '||text[i]=='\t'||text[i]=='\r'||text[i]=='\n'))++i;
        if(i>=text.size()||text[i]!=':')continue;
        ++i;while(i<text.size()&&(text[i]==' '||text[i]=='\t'||text[i]=='\r'||text[i]=='\n'))++i;
        if(i>=text.size()||text[i]!='"')continue;
        const auto end=text.find('"',i+1);
        if(end==text.npos||end-i-1>512)continue;
        out.emplace_back(text.substr(i+1,end-i-1));
    }
    // TOML: modId="name"
    for(size_t at=text.find(key);at!=text.npos&&out.size()<16;at=text.find(key,at+1)) {
        if(at&&(std::isalnum(static_cast<unsigned char>(text[at-1]))||text[at-1]=='"'))continue;
        size_t i=at+key.size();while(i<text.size()&&(text[i]==' '||text[i]=='\t'))++i;
        if(i>=text.size()||text[i]!='=')continue;
        ++i;while(i<text.size()&&(text[i]==' '||text[i]=='\t'))++i;
        if(i>=text.size()||text[i]!='"')continue;
        const auto end=text.find('"',i+1);
        if(end==text.npos||end-i-1>512)continue;
        out.emplace_back(text.substr(i+1,end-i-1));
    }
    return out;
}
// Meteor addons register a "meteor" entrypoint in fabric.mod.json.
inline bool DeclaresMeteorEntrypoint(std::string_view text) {
    const auto entrypoints=text.find(ROOT_CSTR("\"entrypoints\""));
    if(entrypoints==text.npos)return false;
    const auto meteor=text.find(ROOT_CSTR("\"meteor\""),entrypoints);
    if(meteor==text.npos||meteor-entrypoints>4096)return false;
    size_t i=meteor+8;while(i<text.size()&&(text[i]==' '||text[i]=='\t'||text[i]=='\r'||text[i]=='\n'))++i;
    if(i>=text.size()||text[i]!=':')return false;
    ++i;while(i<text.size()&&(text[i]==' '||text[i]=='\t'||text[i]=='\r'||text[i]=='\n'))++i;
    return i<text.size()&&text[i]=='[';
}

// Doomsday loader identity from the supplied sample analysis
// (analysis/doomsday/ANALYSIS.md): Main-Class net.java.n, Premain-Class
// net.java.f, XOR/LZMA class records in resources net/java/a..e decoded by
// net/java/l. The x64 helper is extracted from resource b at runtime.
inline const std::string_view kDoomsdayHelperSha256=ROOT_CSTR("3fac7db73b105c20465e965f0a68682166f341dfe624f7c630755e8846b8d992");
struct DoomsdayLayout { bool manifest{}; unsigned resources{}; bool decoder{}; };
template<class HasEntry> DoomsdayLayout DoomsdayLoaderLayout(std::string_view mainClass,std::string_view premainClass,HasEntry hasEntry) {
    DoomsdayLayout layout;
    layout.manifest=mainClass==ROOT_CSTR("net.java.n")&&premainClass==ROOT_CSTR("net.java.f");
    if(!layout.manifest)return layout;
    for(const char* name:{ROOT_CSTR("net/java/a"),ROOT_CSTR("net/java/b"),ROOT_CSTR("net/java/c"),ROOT_CSTR("net/java/d"),ROOT_CSTR("net/java/e")})layout.resources+=hasEntry(name);
    layout.decoder=hasEntry(ROOT_CSTR("net/java/l.class"));
    return layout;
}
inline const char* KnownNativeComponent(std::string hash) {
    for(auto& c:hash)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if(hash==ROOT_CSTR("1b3fa180b0b55b6c064c414132ff377da723b590a5721b1d2d3322637416b542"))return ROOT_CSTR("THDI supplied JNI bridge");
    if(hash==kDoomsdayHelperSha256)return ROOT_CSTR("Doomsday native helper");
    return nullptr;
}

// Deterministic markers from the Root safe detection fixture. They exercise
// the JAR, agent, thread and executable-memory paths; they are not cheats.
inline const std::vector<std::string_view>& FixtureMarkers() {
    static const std::vector<std::string_view> markers={ROOT_CSTR("ROOT_FIXTURE_JAVA_AGENT_v1"),ROOT_CSTR("ROOT_FIXTURE_NATIVE_RWX_MARKER_v1"),
        ROOT_CSTR("ROOT_FIXTURE_BYTECODE_MARKER"),ROOT_CSTR("ROOT_FIXTURE_MOD_v1"),ROOT_CSTR("RootFixture-JavaAgent-Worker")};
    return markers;
}
inline bool IsFixtureMarker(std::string_view value) {
    const auto& markers=FixtureMarkers();
    return std::find(markers.begin(),markers.end(),value)!=markers.end();
}

// Memory hits are registered as "<prefix><family> · <signature>" so the
// report can show one client name for several matched strings.
inline const std::string_view kClientMemoryPrefix=ROOT_CSTR("Detected client in memory: ");
inline const std::string_view kFixtureMemoryPrefix=ROOT_CSTR("Root test fixture marker in memory: ");
inline void DescribeClientMemoryObservation(Detection& d) {
    if(!d.evidence.empty()||!d.sourceFile.empty())return;
    if(d.message.starts_with(kClientMemoryPrefix)) {
        const auto rest=d.message.substr(kClientMemoryPrefix.size());
        const auto split=rest.find(ROOT_CSTR(" \xC2\xB7 "));
        const auto family=rest.substr(0,split),signature=split==rest.npos?std::string{}:rest.substr(split+4);
        d.evidence=ROOT_CSTR("The selected Java process memory contains '")+signature+ROOT_CSTR("', a package or class name used by ")+family+
            ROOT_CSTR(". Java stores loaded class names in its symbol table, so this usually means classes from that client were loaded or referenced in this session. "
            "A mod that only mentions the client (for example a compatibility check) can also contain the name; review the address count and any matching JAR finding.");
        d.evidenceScope=ROOT_CSTR("target process memory");
    } else if(d.message.starts_with(kFixtureMemoryPrefix)) {
        d.evidence=ROOT_CSTR("The selected process memory contains a deterministic marker from the Root safe detection fixture. "
            "The fixture exists to test the scanner and performs no cheating. If you did not load the fixture on purpose, review how it got into this game.");
        d.evidenceScope=ROOT_CSTR("target process memory");
    } else if(d.message.starts_with(ROOT_CSTR("Doomsday loader configuration key: "))) {
        d.evidence=ROOT_CSTR("The selected process memory contains an injection setting key recovered from the decoded classes of the supplied Doomsday loader sample "
            "(inject_mode / inject_attach_mode / inject_run_in_a_new_thread). The loader normally runs in its own Java process; this text inside Minecraft "
            "suggests its classes were loaded here, for example through the agent path. Corroborate with the native loader fingerprint or module findings.");
        d.evidenceScope=ROOT_CSTR("target process memory");
    }
}
}
