#include "scanner/JvmReviewEvidence.hpp"
#include "scanner/JvmLaunchInputs.hpp"
#include "scanner/ManifestReferences.hpp"
#include "scanner/LocalArchiveRead.hpp"
#include "scanner/ZipDirectoryCompatibility.hpp"
#include "scanner/ArchivePayloadEvidence.hpp"
#include "scanner/ArchiveResourceEnvelope.hpp"
#include "scanner/CompressedArchiveResource.hpp"
#include "scanner/EmbeddedPayload.hpp"
#include "scanner/ArchiveResourceReferences.hpp"
#include <deque>
#include <functional>
#include "scanner/JvmBytecode.hpp"
#include "scanner/ClassAnalysis.hpp"
#include "scanner/JavaExecutorEvidence.hpp"
#include "scanner/DragoniteEvidence.hpp"
#include "scanner/EmbeddedExecutor.hpp"
#include "scanner/JvmCodeCapabilities.hpp"
#include "scanner/JvmLiteralStrings.hpp"
#include "scanner/ModScanner.hpp"
#include "scanner/RuntimeJars.hpp"
#include "scanner/KnownClientEvidence.hpp"
#include "scanner/KnownModArchives.hpp"
#include "scanner/KnownModComponents.hpp"
#include "scanner/KnownAimingCode.hpp"
#include "scanner/KnownTriggerCode.hpp"
#include "scanner/ClientFamilyEvidence.hpp"
#include "scanner/ReviewedCombatCohort.hpp"
#include "scanner/SignatureMatcher.hpp"
#include "scanner/UserSignatures.hpp"
#include "scanner/ObfuscatorMarkers.hpp"
#include <Windows.h>
#include <shellapi.h>
#include <psapi.h>
#pragma comment(lib,"psapi.lib")
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")
#include <miniz.h>
#include <fstream>
#include <set>
#include <stdexcept>
#include <map>
#include <sstream>
#include <chrono>

namespace scanner {
namespace mod_review {
std::wstring Wide(const std::string& s) {
    int size=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);
    std::wstring w(size,0);MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),w.data(),size);return w;
}
std::string Utf8(const std::filesystem::path& p) {auto s=p.u8string();return {s.begin(),s.end()};}
std::string Sha256(const std::string& data) {
    BCRYPT_ALG_HANDLE algorithm{};
    if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return {};
    unsigned char digest[32]{};
    auto status=BCryptHash(algorithm,nullptr,0,reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),static_cast<ULONG>(data.size()),digest,32);
    BCryptCloseAlgorithmProvider(algorithm,0);
    if(status<0)return {};
    const char* digits="0123456789abcdef";std::string hash;
    for(auto c:digest){hash+=digits[c>>4];hash+=digits[c&15];}return hash;
}
using MethodReference=JvmMethodReference;
using class_analysis::ClassInfo;
using class_analysis::ParseClass;
struct Zip {
    std::string compatible;
    mz_zip_archive zip{};bool open{};
    explicit Zip(const std::string& data) {
        open=mz_zip_reader_init_mem(&zip,data.data(),data.size(),0)!=0;
        if(!open&&NormalizeEmptyZipDirectories(data,compatible)){
            if(zip.m_pState)mz_zip_reader_end(&zip);
            zip={};open=mz_zip_reader_init_mem(&zip,compatible.data(),compatible.size(),0)!=0;
        }
    }
    ~Zip(){if(open)mz_zip_reader_end(&zip);}
};
} // mod_review helpers
__declspec(noinline) void ReviewExecutorArchiveCohort(const std::vector<std::string>& cohort,
    std::set<std::string>& emitted,const std::function<void(const std::string&,const std::string&)>& emit) {
            if(cohort.empty()||cohort.front().starts_with("com/vora/agent/"))return;
            const auto key=mod_review::Sha256(cohort.front());
            if(!key.empty()&&!emitted.insert(key).second)return;
            std::string components;for(const auto& name:cohort)components+=name+"; ";
            emit("Java executor agent components (review)","Independently parsed classes within this archive/container form a coherent agent bootstrap and script-loader/dispatch cohort: "+components+
                "Typed entry points, matching property namespace and reachable loader/dispatch calls were checked. Related components may reside in different nested archives; class-loader visibility is not established. This is static archive content, not proof of agent attachment, script execution or cheating.");
        }
namespace mod_review {
struct ArchiveExecutorScope {ExecutorCohorts cohorts;std::set<std::string> emitted;};
struct Analyzer {
    ScanSummary& summary;const std::atomic<bool>& cancel;
    SignatureMatcher matcher;
    size_t budget=512*1024*1024,inputBudget=256*1024*1024,archives=0,classes=0,skipped=0;
    size_t contextMatches=0,contextOmitted=0;
    static constexpr unsigned maxArchiveDepth=6;
    size_t nestedDepthLimited=0;
    size_t envelopeInputs=0,envelopeIncomplete=0,envelopeBudget=64*1024*1024;
    std::chrono::steady_clock::duration envelopeWork{};
    CombatBudget combatBudget;size_t combatClassesReviewed=0,combatStates=0;
    size_t compressedResources=0,compressedIncomplete=0,compressedBudget=32*1024*1024,base64Archives=0;
    std::chrono::steady_clock::duration compressedWork{};
    size_t codeBudget=32*1024*1024,codeInspected=0,codeUnavailable=0,codeReviews=0;
    size_t prefixProbes=0,referencedProbes=0,referencedSelections=0,prefixUnavailable=0;bool prefixLimited=false;
    std::chrono::steady_clock::duration prefixWork{};
    size_t archivePrefixProbes=0,directoryDataEntries=0;
    size_t containerImages=0,containerIncomplete=0,archiveContainerImages=0;
    size_t literalBudget=16*1024*1024,builderCodeBudget=16*1024*1024,encodedInputBudget=32*1024*1024,encodedInputs=0,encodedIncomplete=0;
    struct ContainerAllowance{size_t images{},bytes=32*1024*1024;std::chrono::steady_clock::duration work{};};
    ContainerAllowance ordinaryContainers,referencedContainers;
    ArchivePrefixKind Probe(mz_zip_archive* zip,mz_uint index,bool referenced,bool& attempted){
        attempted=false;
        if(cancel||prefixProbes>=8192||(!referenced&&archivePrefixProbes>=128)||prefixWork>=std::chrono::seconds(2)){prefixLimited=true;return ArchivePrefixKind::None;}
        attempted=true;++prefixProbes;if(referenced)++referencedProbes;else ++archivePrefixProbes;
        const auto started=std::chrono::steady_clock::now();
        struct Prefix {std::string bytes;const std::atomic<bool>& cancel;};Prefix prefix{{},cancel};
        // Abort decompression after the first output block. Only four bytes are
        // retained for candidate selection; the normal bounded/CRC read follows.
        mz_zip_reader_extract_to_callback(zip,index,[](void* opaque,mz_uint64 offset,const void* data,size_t length)->size_t{
            auto& p=*static_cast<Prefix*>(opaque);if(p.cancel||offset!=0)return 0;
            p.bytes.assign(static_cast<const char*>(data),std::min<size_t>(4,length));return 0;
        },&prefix,0);
        prefixWork+=std::chrono::steady_clock::now()-started;
        if(prefix.bytes.size()<2)++prefixUnavailable;
        if(prefix.bytes==std::string_view("\x89PNG",4))return ArchivePrefixKind::Png;
        if(EnvelopeXorPrefix(prefix.bytes)||EnvelopeHexPrefix(prefix.bytes)||EnvelopeBase64Prefix(prefix.bytes))return ArchivePrefixKind::Base64Zip;
        return ClassifyArchivePrefix(prefix.bytes);
    }
    Analyzer(ScanSummary& s,const std::atomic<bool>& c):summary(s),cancel(c) {
        for(size_t i=0;i<UserSignatures.size();++i)matcher.Add(UserSignatures[i],static_cast<int>(i));
        matcher.Build();
    }
    __declspec(noinline) void Finding(const std::string& file,const std::string& message,const std::string& evidence,Severity severity,const std::string& hash) {
        const bool referenceOnly=message.starts_with("Detected mod ghost client")||message.starts_with("Detected mod cheat signature: ")||
            message.starts_with("Embedded native client indicator")||message.starts_with("Native client indicator in mod/profile file")||
            message=="Native content under archive extension (context)"||message=="Suspicious combat attack mixin injection"||
            message=="Detected obfuscated cheat string: Mathematical double-struck unicode"||message=="Detected target-triggered auto-attack logic"||
            message=="Detected reach/hitbox expander logic"||message=="Detected mod string encryption routine"||message=="Detected cross-class aim assist logic (review)";
        if(referenceOnly){
            if(contextMatches<512){++contextMatches;summary.notes.push_back("Context only: static naming/capability rule '"+message+"' matched "+file+
                " (SHA-256 "+hash+"). Rule input: "+evidence+" Names, unused constants, API combinations and file extensions do not establish implemented behavior, invocation, injection or cheating.");}
            else ++contextOmitted;
            return;
        }
        // These features exist in vanilla Minecraft, launchers and ordinary libraries.
        // Keep inspection coverage without turning capability/naming into accusations.
        if(message=="Detected aim assist rotation logic"||message=="Detected triggerbot combat logic"||
           message=="Java agent capability in manifest"||message=="Possible obfuscation: dense short-name pattern"||
           message=="Secondary code loading capability (review)"||
           message=="Mod capability combination (review)"||
           message=="Bytecode acquisition/decoding and class definition in one method (review)"||
           message.starts_with("Possible obfuscator reference: ")||
           message=="Map lookup and inherited class definition in one method (review)") {
            summary.notes.push_back("Context only (not a cheat finding): "+file+" | "+
                (message=="Detected aim assist rotation logic" ? "Rotation API references" :
                 message=="Detected triggerbot combat logic" ? "Combat API references" : message)+
                " | "+evidence+" These features alone do not establish cheating.");
            return;
        }
        Detection d;d.message=message;d.evidence=evidence;d.sourceFile=file;d.severity=severity;d.hits=1;
        d.fileHash=hash;summary.detections.push_back(std::move(d));
    }
    __declspec(noinline) void ReviewEncodedLiteral(std::string_view text,const std::string& origin,const std::string& path,const std::string& name,const std::string& hash,unsigned depth,ArchiveExecutorScope* containerScope,std::set<std::string>& encodedPayloadHashes) {
                    if(text.size()<128)return;
                    std::string prefix;for(char c:text){if(prefix.size()==4)break;if(c==' '||c=='\r'||c=='\n'||c=='\t')continue;prefix+=c;}
                    const bool archiveCandidate=HasBase64ArchivePrefix(prefix);if(!prefix.starts_with("TV")&&!archiveCandidate)return;
                    if(text.size()>encodedInputBudget){++encodedIncomplete;return;}encodedInputBudget-=text.size();++encodedInputs;
                    const auto decoded=DecodePayloadBase64(text,cancel,2*1024*1024);
                    if(decoded.limited){++encodedIncomplete;return;}if(!decoded.valid)return;
                    if(archiveCandidate&&ClassifyArchivePrefix(decoded.bytes)==ArchivePrefixKind::Zip){
                        const auto archiveHash=Sha256(decoded.bytes);if(!archiveHash.empty()&&!encodedPayloadHashes.insert(archiveHash).second)return;
                        if(depth<maxArchiveDepth)Archive(decoded.bytes,path+"!"+name+"[Base64 literal]",depth+1,false,containerScope);else {++skipped;++encodedIncomplete;++nestedDepthLimited;}
                        return;
                    }
                    const auto native=ValidateEmbeddedPe(decoded.bytes);if(!native)return;
                    const auto payloadHash=Sha256(decoded.bytes.substr(0,native.extent));if(!encodedPayloadHashes.insert(payloadHash).second)return;
                    Finding(path,"Embedded encoded native payload in class (review): "+name,
                        "Class resource "+name+" contains a bounded "+(native.dll?"DLL":"native executable")+" layout after strict complete Base64 decoding of "+origin+
                        ", extent "+std::to_string(native.extent)+" bytes, decoded candidate SHA-256 "+payloadHash+
                        ". Native headers/sections were validated; a client name or API string was not required. This is static content, not proof it was decoded, loaded, injected or used to cheat. No class or native code was executed.",Severity::Suspicious,hash);
    }
    __declspec(noinline) void Archive(const std::string& data,const std::string& path,unsigned depth,bool requireMetadata,ArchiveExecutorScope* containerScope=nullptr) {
        if(cancel||archives>=512){++skipped;return;}
        Zip archive(data);
        if(!archive.open){summary.notes.push_back("Unreadable mod archive: "+path);++skipped;return;}
        const auto total=mz_zip_reader_get_num_files(&archive.zip);
        if(total>30000){summary.notes.push_back("Mod archive entry limit exceeded: "+path);++skipped;return;}
        if(requireMetadata) {
            bool mod=false;
            for(auto name:{"fabric.mod.json","quilt.mod.json","META-INF/mods.toml","META-INF/neoforge.mods.toml","mcmod.info"})
                if(mz_zip_reader_locate_file(&archive.zip,name,nullptr,0)>=0)mod=true;
            if(!mod)return;
        }
        ++archives;
        // Nested calls keep their own archive allowance; total probe work is
        // shared so one resource-heavy startup archive cannot consume it all.
        const auto previousProbes=archivePrefixProbes;archivePrefixProbes=0;
        struct RestoreProbeCount{size_t& value;size_t old;~RestoreProbeCount(){value=old;}}restore{archivePrefixProbes,previousProbes};
        const auto previousContainers=archiveContainerImages;archiveContainerImages=0;
        RestoreProbeCount restoreContainers{archiveContainerImages,previousContainers};
        const auto hash=Sha256(data);
        if(IsSuppliedDoomsdayArchive(hash))
            Finding(path,"Supplied Doomsday archive identified (SHA-256)",
                "Archive bytes exactly match the sample supplied as Doomsday (SHA-256 "+hash+
                "). This identifies the archive, not successful injection or execution in the selected game. Review archive provenance and runtime evidence.",
                Severity::Suspicious,hash);
        if(const auto* known=FindKnownModArchive(hash))
            Finding(path,std::string(known->name)+" archive identified (review)",
                std::string(known->supplied?"Archive bytes exactly match the user-supplied ":"Archive bytes exactly match the independently reviewed published ")+std::string(known->name)+" release "+std::string(known->release)+
                " (SHA-256 "+hash+"). This identifies current archive content, not a verified loaded mod, execution, injection or cheating. Review the selected profile, file provenance and other findings. Modified or different releases require independent review.",Severity::Suspicious,hash);
        size_t memberCount=0,shortMembers=0,classCount=0,shortClasses=0;
        ExecutorCohorts executorCohorts;
        DragoniteCohorts dragoniteCohorts;
        ReviewedCombatCohort reviewedCombat;
        uint32_t cleanupRoles=0;bool replacementWithTimestamp=false,cleanResource=false,configReference=false;
        KnownModComponentReview knownComponents;
        std::set<std::string> familyDeclarations,familyClasses;
        std::vector<CombatClassCode> combatClasses;
        ArchiveExecutorScope ownContainerScope;const bool ownsContainerScope=!containerScope;
        if(!containerScope)containerScope=&ownContainerScope;
        std::string shortEvidence;
        std::map<int,std::string> matches;
        std::map<std::string,std::string> markers;
        size_t networkClasses=0,capabilityFindings=0,namingOnlyClasses=0;
        bool hasEmbeddedNative = false;
        std::string embeddedNativeName;
        bool hasEmbeddedMod = false;
        std::string embeddedModName;
        bool hasMapperClass = false;
        std::map<std::string, std::set<std::string>> packageValues;
        std::set<std::string> triggeredAimAssistPkgs;
        std::set<std::string> triggeredTriggerbotPkgs;
        auto lower=[](std::string value){for(auto& c:value)if(c>='A'&&c<='Z')c+=32;return value;};
        // Read complete names: miniz's fixed-size stat filename may be truncated.
        std::vector<std::string> entryNames(total);std::map<std::string,std::vector<mz_uint>> resourceIndices;
        std::deque<std::pair<mz_uint,bool>> work;std::vector<bool> visited(total),queuedReference(total);
        size_t nameBytes=0,selectedReferences=0,nameFailures=0;
        for(mz_uint i=0;i<total&&!cancel;++i){
            const auto needed=mz_zip_reader_get_filename(&archive.zip,i,nullptr,0);
            if(needed<=1||needed>4097||needed>8*1024*1024-nameBytes){++skipped;++nameFailures;continue;}
            std::string name(needed,'\0');
            if(mz_zip_reader_get_filename(&archive.zip,i,name.data(),needed)!=needed||name.back()!=0){++skipped;++nameFailures;continue;}
            name.pop_back();if(name.find('\0')!=name.npos){++skipped;++nameFailures;continue;}
            nameBytes+=needed;entryNames[i]=name;resourceIndices[name].push_back(i);
            if(lower(name).ends_with(".class"))work.emplace_back(i,false);
        }
        for(mz_uint i=0;i<total;++i)if(!entryNames[i].empty()&&!lower(entryNames[i]).ends_with(".class"))work.emplace_back(i,false);
        while(!work.empty()&&!cancel){
            const auto [i,referenced]=work.front();work.pop_front();if(visited[i])continue;
            mz_zip_archive_file_stat stat{};
            if(!mz_zip_reader_file_stat(&archive.zip,i,&stat)){++skipped;visited[i]=true;continue;}
            // miniz treats directory-marked members as empty even when sizes
            // advertise data. Do not report that unsupported interpretation as
            // a successful inspection or infer a cheat from directory metadata.
            if(stat.m_is_directory){
                if(stat.m_uncomp_size||stat.m_comp_size){++directoryDataEntries;++skipped;}
                visited[i]=true;continue;
            }
            const auto& name=entryNames[i];
            std::string lowerName = lower(name);
            bool isClass=lowerName.ends_with(".class"),isJar=lowerName.ends_with(".jar");
            bool isManifest=lowerName=="meta-inf/manifest.mf";
            bool isJson=lowerName=="fabric.mod.json"||name.ends_with(".mixins.json")||name.ends_with("mixin.json");
            bool isDll=lowerName.ends_with(".dll");
            bool isPotentialDisguised = !isClass && !isJar && !isManifest && !isJson &&
                (name.ends_with(".bin") || name.ends_with(".dat") || name.ends_with(".so") || name.ends_with(".tmp") ||
                 lowerName.find("native") != std::string::npos || lowerName.find("payload") != std::string::npos ||
                 lowerName.find("mapper") != std::string::npos || lowerName.find("inject") != std::string::npos);

            if(!isClass && !isJar && !isManifest && !isJson && !isDll && !isPotentialDisguised){
                if(stat.m_is_directory||stat.m_is_encrypted||stat.m_uncomp_size<2)continue;
                bool attempted{};const auto kind=Probe(&archive.zip,i,referenced,attempted);
                if(attempted)visited[i]=true;
                if(kind==ArchivePrefixKind::None)continue;
                isClass=kind==ArchivePrefixKind::JavaClass;
                isPotentialDisguised=!isClass;
            }
            visited[i]=true;
            const size_t limit=isJar?32*1024*1024:8*1024*1024;
            if(stat.m_uncomp_size>limit||stat.m_uncomp_size>budget||stat.m_is_encrypted){++skipped;continue;}
            budget-=static_cast<size_t>(stat.m_uncomp_size);
            std::string bytes(static_cast<size_t>(stat.m_uncomp_size),'\0');
            if(!mz_zip_reader_extract_to_mem(&archive.zip,i,bytes.data(),bytes.size(),0)){++skipped;continue;}

            // Entry names select bounded candidates, not the parser for complete
            // captured ZIP/class content. Reserved metadata/class/native names
            // must not suppress independently parsed nested components.
            const auto contentKind=ClassifyArchivePrefix(bytes);
            if(contentKind==ArchivePrefixKind::Zip&&!isJar){
                summary.notes.push_back("Context only: archive content in resource "+path+"!"+name+" is inspected recursively. Resource naming does not prove malicious packaging or loading.");
                hasEmbeddedMod=true;if(embeddedModName.empty())embeddedModName=name;
                if(depth<maxArchiveDepth)Archive(bytes,path+"!"+name,depth+1,false,containerScope);else {++skipped;++nestedDepthLimited;}
                continue;
            }
            if(contentKind==ArchivePrefixKind::JavaClass){
                isClass=true;isJar=isManifest=isJson=isDll=isPotentialDisguised=false;
            }

            if((EnvelopeXorPrefix(bytes)||EnvelopeHexPrefix(bytes)||EnvelopeBase64Prefix(bytes)||HasCompressedResourceHeader(bytes)||std::string_view(bytes).substr(0,std::min<size_t>(4096,bytes.size())).find(std::string_view("PK\x03\x04",4),1)!=std::string::npos)&&contentKind!=ArchivePrefixKind::Zip&&contentKind!=ArchivePrefixKind::JavaClass&&contentKind!=ArchivePrefixKind::NativeCandidate){
                if(envelopeInputs>=64||!envelopeBudget||envelopeWork>=std::chrono::seconds(2)){++envelopeIncomplete;}
                else {++envelopeInputs;const auto started=std::chrono::steady_clock::now();
                    auto decoded=DecodeArchiveEnvelope(bytes,cancel,envelopeBudget,started+(std::chrono::seconds(2)-envelopeWork));envelopeWork+=std::chrono::steady_clock::now()-started;
                    if(decoded.limited)++envelopeIncomplete;
                    if(decoded.valid){if(depth<maxArchiveDepth)Archive(decoded.bytes,path+"!"+name+"[decoded resource]",depth+1,false,containerScope);else {++skipped;++envelopeIncomplete;++nestedDepthLimited;}continue;}
                }
            }

            if(HasBase64ArchivePrefix(bytes)){
                if(base64Archives>=64||bytes.size()>encodedInputBudget){++encodedIncomplete;continue;}
                ++base64Archives;encodedInputBudget-=bytes.size();
                const auto decoded=DecodePayloadBase64(bytes,cancel,2*1024*1024);
                if(!decoded.valid){++encodedIncomplete;continue;}
                if(ClassifyArchivePrefix(decoded.bytes)==ArchivePrefixKind::Zip){
                    if(depth<maxArchiveDepth)Archive(decoded.bytes,path+"!"+name+"[Base64]",depth+1,false,containerScope);else {++skipped;++encodedIncomplete;++nestedDepthLimited;}
                }
                continue;
            }

            if(HasCompressedResourceHeader(bytes)){
                if(compressedResources>=64||!compressedBudget||compressedWork>=std::chrono::seconds(1)){++compressedIncomplete;continue;}
                ++compressedResources;const auto started=std::chrono::steady_clock::now();
                auto decoded=DecodeCompressedArchiveResource(bytes,cancel,std::min<size_t>(8*1024*1024,compressedBudget));
                compressedWork+=std::chrono::steady_clock::now()-started;
                if(!decoded.valid){++compressedIncomplete;continue;}
                compressedBudget-=decoded.bytes.size();
                if(ClassifyArchivePrefix(decoded.bytes)==ArchivePrefixKind::Zip){
                    if(depth<maxArchiveDepth)Archive(decoded.bytes,path+"!"+name+"["+decoded.format+"]",depth+1,false,containerScope);else {++skipped;++compressedIncomplete;++nestedDepthLimited;}
                }
                // Only complete decoded ZIP streams enter archive analysis.
                // Other decoded data and compression itself produce no finding.
                continue;
            }

            if(IsPngPayload(bytes)){
                auto& allowance=referenced?referencedContainers:ordinaryContainers;
                if((!referenced&&archiveContainerImages>=16)||allowance.images>=128||allowance.work>=std::chrono::seconds(1)||!allowance.bytes){++containerIncomplete;continue;}
                ++containerImages;++allowance.images;if(!referenced)++archiveContainerImages;
                const auto started=std::chrono::steady_clock::now();
                const auto content=InspectEmbeddedPayload(bytes,cancel,std::min<size_t>(allowance.bytes,16*1024*1024));
                allowance.work+=std::chrono::steady_clock::now()-started;allowance.bytes-=std::min(allowance.bytes,content.decodedBytes);
                if(!content.complete){++containerIncomplete;summary.notes.push_back("PNG payload review incomplete in "+path+"!"+name+": "+content.reason+". Missing content is not a clean result.");}
                for(const auto& candidate:content.findings)
                    Finding(path,"Embedded native payload in PNG (review): "+name,
                        "Resource "+name+" contains a bounded "+(candidate.dll?"DLL":"native executable")+
                        " file layout via "+candidate.route+", candidate offset "+std::to_string(candidate.offset)+
                        " within that reconstructed stream, file extent "+std::to_string(candidate.extent)+
                        " bytes. PNG framing/CRC and native header/section bounds were checked. Payload text, filename and directory reputation were not used. "
                        "These static bytes may be unused or legitimate; decoding/reassembly does not prove loading, injection, an external writer or cheating. Resources were not executed.",Severity::Suspicious,hash);
                continue;
            }

            if(isDll || isPotentialDisguised) {
                const bool isPe=HasBoundedPeSignature(bytes);
                if (isDll || isPe) {
                    if(isPe){hasEmbeddedNative=true;if(embeddedNativeName.empty())embeddedNativeName=name;}
                    const auto native=ValidateEmbeddedPe(bytes);const auto resourceName=lower(name);
                    if(native&&(resourceName.ends_with(".png")||resourceName.ends_with(".jpg")||resourceName.ends_with(".gif")||resourceName.ends_with(".webp")))
                        Finding(path,"Embedded native file under image extension (review): "+name,
                            "Resource "+name+" is a complete bounded native "+(native.dll?"DLL":"executable")+" layout, extent "+std::to_string(native.extent)+
                            " bytes, rather than image bytes. Headers and section extents were validated independently of client-marker text. This is current archive content, not proof of loading, external injection, cheating or deliberate disguise.",Severity::Suspicious,hash);
                    const std::string lowerDllBytes=lower(bytes);
                    static const char* const clientMarkers[]={"driplite","drip_","dreamclient","kuraclient","ravenbplus","doomsday","bloomclient","dragoniteclient","silentaim","killaura","velocityspoof","reachadjust","javainjector","pemapper"};
                    std::string marker;
                    for(const auto* value:clientMarkers)if(lowerDllBytes.find(value)!=lowerDllBytes.npos){marker=value;break;}
                    if(!marker.empty())Finding(path,"Embedded native client indicator (review): "+name,
                        "Current resource bytes contain static client marker '"+marker+"'. Names and directories did not suppress inspection; text can be unused or coincidental, and loading/injection is unverified.",Severity::Suspicious,hash);
                    else summary.notes.push_back("Context only: native-candidate resource "+path+"!"+name+
                        (isPe?" contains bounded MZ/PE signatures":" has a native-library extension but PE structure was not validated")+
                        ". Native/JNI/agent capabilities alone do not establish a cheat; resources were not executed.");
                    continue;
                }
                if (isPotentialDisguised) continue;
            }
            if(isJson) {
                if(!ReadClientFamilyDeclarations(bytes,familyDeclarations))summary.notes.push_back("Client-family metadata was invalid or outside its size/nesting limit in "+path+"!"+name+"; class and byte identities remain independently reviewed.");
                if(bytes.find("com.arctic.yourmod")!=std::string::npos)
                    Finding(path,"Detected mod ghost client: Arctic","Mod config references Arctic ghost client package: com.arctic.yourmod",Severity::Detect,hash);
                if(bytes.find("me.foksha.whoami")!=std::string::npos)
                    summary.notes.push_back("Context only: mod configuration in "+path+" references namespace me.foksha.whoami. Package naming alone does not establish cheat behavior.");
                if(bytes.find("dev.isxander.debugify.client.modzik")!=std::string::npos)
                    Finding(path,"Detected mod ghost client: Modzik backdoor","Mod config references Modzik backdoor package",Severity::Detect,hash);
                if(bytes.find("MinecraftClientDoAttackFriendsMixin")!=std::string::npos||
                   bytes.find("MinecraftClientDoAttackMixin")!=std::string::npos)
                    Finding(path,"Suspicious combat attack mixin injection",name+" injects attack hooks into MinecraftClient",Severity::Detect,hash);
                continue;
            }
            if(isManifest) {
                std::istringstream lines(bytes);std::string line,unfolded;
                while(std::getline(lines,line)) {
                    if(!line.empty()&&line.back()=='\r')line.pop_back();
                    if(line.starts_with(" "))unfolded+=line.substr(1);else unfolded+='\n'+line;
                }
                std::istringstream entries(unfolded);
                while(std::getline(entries,line)) {
                    auto colon=line.find(':');if(colon==std::string::npos)continue;
                    auto key=lower(line.substr(0,colon)),value=line.substr(colon+1);
                    value.erase(0,value.find_first_not_of(" \t"));
                    if(key=="premain-class"||key=="agent-class"||key=="boot-class-path"||
                        ((key=="can-redefine-classes"||key=="can-retransform-classes"||key=="can-set-native-method-prefix")&&lower(value)=="true")) {
                        std::string lowerVal = lower(value);
                        std::string lowerPath = lower(path);
                        static const char* const kBenignModOrLibSubstrings[] = {
                            "fabric-language-kotlin", "kotlin", "kotlinx", "jetbrains",
                            "spongepowered", "architectury", "fabric-loader", "forge", "neoforge",
                            "bytebuddy", "javassist", "caffeinemc", "sodium", "iris", "modmenu"
                        };
                        bool isBenign = false;
                        for (const auto* s : kBenignModOrLibSubstrings) {
                            if (lowerPath.find(s) != std::string::npos) { isBenign = true; break; }
                        }
                        if (key == "boot-class-path" && (lowerVal == "." || lowerVal.empty())) isBenign = true;
                        static const char* const kBenignAgentPrefixes[] = {
                            "net.fabricmc", "net/fabricmc",
                            "org.spongepowered", "org/spongepowered",
                            "com.mojang", "com/mojang",
                            "net.minecraft", "net/minecraft",
                            "net.neoforged", "net/neoforged",
                            "cpw.mods.fml", "cpw/mods/fml",
                            "org.lwjgl", "org/lwjgl",
                            "org.jetbrains", "org/jetbrains",
                            "kotlin", "com.google"
                        };
                        for (const auto* pfx : kBenignAgentPrefixes) {
                            if (lowerVal.starts_with(pfx)) { isBenign = true; break; }
                        }
                        if (!isBenign) {
                            Finding(path,"Java agent capability in manifest",line+"; capability declaration does not show that an agent was used.",Severity::Warning,hash);
                        }
                    }
                }
                continue;
            }
            if(isJar) {
                const bool isStandardJiJ = (name.starts_with("META-INF/jars/") ||
                                            name.starts_with("META-INF/libraries/") ||
                                            name.starts_with("META-INF/jar-in-jar/") ||
                                            lowerName.find("fabric-api") != std::string::npos);
                if (!isStandardJiJ) {
                    hasEmbeddedMod = true;
                    if (embeddedModName.empty()) embeddedModName = name;
                }
                if(depth<maxArchiveDepth)Archive(bytes,path+"!"+name,depth+1,false,containerScope);else {++skipped;++nestedDepthLimited;}
                continue;
            }
            try {
                auto info=ParseClass(bytes,codeBudget,literalBudget,builderCodeBudget,&combatBudget);
                if(info.extent==bytes.size()){
                    if(const auto match=MatchClientPackage(info.internalName);match.family)familyClasses.insert(match.family->name);
                    dragoniteCohorts.Observe(info);executorCohorts.Observe(info);containerScope->cohorts.Observe(info);
                    if(ReviewedCombatCohort::CandidateSize(bytes.size())||KnownModComponentReview::CandidateSize(bytes.size())||
                       KnownAimingCandidateSize(bytes.size())||KnownTriggerCandidateSize(bytes.size())){
                        const auto classHash=Sha256(bytes);
                        reviewedCombat.Observe(bytes.size(),classHash);knownComponents.Observe(bytes.size(),classHash);
                        if(const auto* trigger=FindKnownTriggerCode(bytes.size(),classHash))
                            Finding(path,"Known trigger module identified","A complete parsed class matches the independently reviewed published trigger implementation "+std::string(trigger->name)+
                                ". This is exact code identity in inspected content, not proof of attachment, automatic attack execution or use.",Severity::Detect,hash);
                        if(const auto* aiming=FindKnownAimingCode(bytes.size(),classHash))
                            Finding(path,"Known aiming module identified","A complete parsed class matches the independently reviewed published aiming implementation "+std::string(aiming->name)+
                                ". This is exact code identity in the inspected archive, not a class-name or resource-name match, live class identity, feature execution or proof of use.",Severity::Detect,hash);
                    }
                }
                ++classes;++classCount;encodedIncomplete+=info.literalLimited;
                std::set<std::string> encodedPayloadHashes;
                auto inspectEncoded=[&](std::string_view text,const std::string& origin){
                    ReviewEncodedLiteral(text,origin,path,name,hash,depth,containerScope,encodedPayloadHashes);
                };
                for(const auto& literal:info.literals)inspectEncoded(literal,"one CONSTANT_String literal (possibly unused)");
                for(const auto& literal:info.assembled)inspectEncoded(literal.text,"a typed linear literal-only StringBuilder/StringBuffer sequence at bytecode offset "+std::to_string(literal.pc)+", "+std::to_string(literal.parts)+" parts; method execution is unverified");
                // Inspect referenced resources before ordinary prefix sampling can
                // exhaust its per-archive allowance. A literal selects bytes only.
                for(const auto& literal:info.literals)for(const auto& candidate:ArchiveResourceReferenceCandidates(literal,info.internalName)){
                    const auto found=resourceIndices.find(candidate);if(found==resourceIndices.end())continue;
                    for(const auto index:found->second){
                        if(visited[index]||queuedReference[index]||lower(entryNames[index]).ends_with(".class"))continue;
                        if(selectedReferences>=64){prefixLimited=true;continue;}
                        queuedReference[index]=true;++selectedReferences;++referencedSelections;work.emplace_front(index,true);
                    }
                }
                codeInspected+=info.codeInspected;codeUnavailable+=info.codeUnavailable;
                for(const auto& literal:info.strings){cleanResource|=literal.ends_with("clean.jar");configReference|=literal.find("continuity_config.json")!=std::string::npos;}
                for(const auto& method:info.code){uint32_t roles=0;for(const auto& call:method.calls)roles|=JvmInvocationRoles(call);cleanupRoles|=roles;replacementWithTimestamp|=(roles&(JvmArchiveWrite|JvmTimestampRestore))==(JvmArchiveWrite|JvmTimestampRestore);}
                for(const auto& method:info.code)for(const auto& message:JvmMethodCapabilityReviews(method.calls)){
                    if(codeReviews>=128){++codeUnavailable;continue;}++codeReviews;
                    std::string evidence="Class resource "+name+", method "+method.method+" has decoded invocation sites for ";
                    for(const auto& call:method.calls){if(evidence.size()>1800)break;evidence+=call.owner+"."+call.name+"; ";}
                    evidence+="normal branch reachability and handlers covering reached instructions were considered; exception types and thrown paths remain conservative. Unused constant-pool references and bytes inside operands do not count. No receiver/data-flow, feasible branch predicate, method invocation, class loading or execution was established. Plugin loaders, instrumentation and mod frameworks can legitimately match.";
                    Finding(path,message,evidence,Severity::Suspicious,hash);
                }
                if(const auto identity=VoraClassEvidence(info);!identity.empty())Finding(path,"Vora Java executor components (review): "+info.internalName,
                    "Class resource "+name+" matches "+identity+". Full class structure and typed declarations were parsed; code evidence uses instruction boundaries and reachable calls when applicable. Archive filename was not used. This identifies executor code in the inspected archive, not proof that an agent attached, a script ran or cheating occurred.",Severity::Suspicious,hash);
                if(info.extent==bytes.size()&&(!info.combat.methods.empty()||!info.combat.aliases.empty())){
                    if(combatClasses.size()<256)combatClasses.push_back(std::move(info.combat));else ++combatBudget.limited;
                }
                const auto logicalName=info.internalName.empty()?name:info.internalName+".class";
                if(logicalName!=name)summary.notes.push_back("Class internal-name reference '"+info.internalName.substr(0,4096)+"' recovered in "+path+"!"+name+
                    ". Class bytes are analyzed independently of the resource name; a declaration is not proof of loading.");
                auto simple=logicalName.substr(logicalName.find_last_of('/')==std::string::npos?0:logicalName.find_last_of('/')+1);
                if(simple.ends_with(".class"))simple.resize(simple.size()-6);
                if(simple.size()<=2 && simple!="R") {++shortClasses;if(shortEvidence.size()<400)shortEvidence+=name+"; ";}
                for(const auto& member:info.names){++memberCount;if(member.size()<=2)++shortMembers;}

                std::string pkg;
                auto lastSlash = logicalName.find_last_of('/');
                if (lastSlash != std::string::npos) pkg = logicalName.substr(0, lastSlash);
                for (const auto& s : info.strings) packageValues[pkg].insert(s);

                // 1. Direct ghost client class check
                if(logicalName.find("com/arctic/yourmod/")!=std::string::npos||simple=="PandoraClientScreen"||
                   simple=="AimAssistHandler"||simple=="TriggerbotHandler"||simple=="HitboxExpanderConfig")
                    Finding(path,"Detected mod ghost client: Arctic","Declared class-name match: "+logicalName+" (resource "+name+")",Severity::Detect,hash);
                else if(logicalName.find("com/vladmarica/betterpingdisplay/module/combat/")!=std::string::npos||
                        simple=="ReachAdjust"||simple=="SnapAim"||simple=="SmoothLook"||simple=="TargetTracker"||simple=="HellionScreen")
                    Finding(path,"Detected mod ghost client: ReachAdjust / Combat backdoor","Declared class-name match: "+logicalName+" (resource "+name+")",Severity::Detect,hash);
                else if(logicalName.find("dev/isxander/debugify/client/modzik/")!=std::string::npos||
                        simple=="ModzikSubsystem"||simple=="TBot")
                    Finding(path,"Detected mod ghost client: Modzik backdoor","Declared class-name match: "+logicalName+" (resource "+name+")",Severity::Detect,hash);
                else if(logicalName.find("me/foksha/whoami/")!=std::string::npos)
                    summary.notes.push_back("Context only: class "+name+" in "+path+" declares namespace me/foksha/whoami. Package naming alone does not establish cheat behavior.");
                else if(logicalName.find("com/desirable/cc/")!=std::string::npos||
                        logicalName.find("javainjector/")!=std::string::npos||
                        simple=="GameRendererGhostHandMixin"||simple=="GhostHandHelper"||
                        simple=="GhostHandState"||simple=="TooltipOverlayRender")
                    Finding(path,"Detected mod ghost client: Bloom","Declared class-name match: "+logicalName+" (resource "+name+")",Severity::Detect,hash);

                // 2. Reversed and obfuscated cheat method names
                static const std::set<std::string> kReversedCheatNames = {
                    "ecnereffiDelnAteG", "snoitatoRteG", "noitisoPmorFnoitatoRteG",
                    "voFniSi", "delBanesI", "esabPiDisa", "atleDnoitatoR",
                    "tnevE2DeredneRerPno", "tnevEkciTperPno", "aremaCsoP", "aremaCtoR",
                    "soPtegraT", "tegraTdetceleS", "sgnitteSteG", "sgnitteStsiger",
                    "getAaAngleDifference", "getAaRotations", "getAaRotationsFromPosition",
                    "isAaInFov", "smoothAim", "findCrosshairTarget"
                };
                for(const auto& member:info.names) {
                    if(kReversedCheatNames.contains(member)) {
                        Finding(path,"Detected mod ghost client: Reversed cheat method","Class "+name+" defines obfuscated cheat method: "+member,Severity::Detect,hash);
                        break;
                    }
                }

                // 3. Mathematical Double-Struck unicode symbols (Aim / Bot / FOV / Distance / Invisibles / Delay / Slot)
                for(const auto& val:info.strings) {
                    bool hasMathSymbol = (val.find("\xED\xA0\xB5")!=std::string::npos &&
                                         (val.find("\xED\xB4\xB8")!=std::string::npos ||
                                          val.find("\xED\xB4\xB9")!=std::string::npos ||
                                          val.find("\xED\xB4\xBD")!=std::string::npos ||
                                          val.find("\xED\xB4\xBB")!=std::string::npos ||
                                          val.find("\xED\xB5\x80")!=std::string::npos ||
                                          val.find("\xED\xB5\x84")!=std::string::npos ||
                                          val.find("\xED\xB5\x8A")!=std::string::npos)) ||
                                         (val.find("\xF0\x9D\x94\xB8")!=std::string::npos ||
                                          val.find("\xF0\x9D\x94\xB9")!=std::string::npos ||
                                          val.find("\xF0\x9D\x94\xBD")!=std::string::npos ||
                                          val.find("\xF0\x9D\x94\xBB")!=std::string::npos ||
                                          val.find("\xF0\x9D\x95\x80")!=std::string::npos ||
                                          val.find("\xF0\x9D\x95\x84")!=std::string::npos ||
                                          val.find("\xF0\x9D\x95\x8A")!=std::string::npos);
                    if(hasMathSymbol) {
                        Finding(path,"Detected obfuscated cheat string: Mathematical double-struck unicode","Class "+name+" contains mathematical alphanumeric symbol string representing Aim/Bot/FOV setting.",Severity::Detect,hash);
                        break;
                    }
                }

                // 4. Backdoor indicator strings in constant pool
                static const std::set<std::string> kCheatIndicators = {
                    "setExpandHitboxEnabled", "setStaticHitboxEnabled", "StringCrypter",
                    "ModzikSubsystem", "aaFov", "aaYawRemainder", "aaPitchRemainder",
                    "AA_ROTATION_BLEND", "PandoraClientScreen", "ReachAdjust",
                    "SnapAim", "TargetTracker", "gcdMin", "expandHitbox", "hitboxExpander",
                    "HitBoxesModule", "getMouseGcd", "smoothAim", "aaStickyTarget",
                    "GameRendererGhostHandMixin", "GhostHandHelper", "GhostHandState",
                    "TooltipOverlayRender", "javainjector/Injector", "javainjector/PeMapper", "desirable.cc"
                };
                for(const auto& val:info.strings) {
                    if(kCheatIndicators.contains(val)) {
                        Finding(path,"Detected mod ghost client indicator","Class "+name+" references cheat indicator: "+val,Severity::Detect,hash);
                        break;
                    }
                }

                // 5. Declared cheat members (methods and fields)
                static const std::set<std::string> kCheatMembers = {
                    "aaYawRemainder", "aaPitchRemainder", "aaFov", "gcdMin",
                    "expandHitbox", "aimAssistEnabled", "triggerbotEnabled",
                    "reachDistance", "reachAdjust", "snapAim", "smoothAim",
                    "targetTracker", "hitboxExpander", "getMouseGcd",
                    "detectAaManualHit", "isAaCandidate", "isAaInFov",
                    "getAaRotations", "getAaRotationsFromPosition",
                    "getAaAngleDifference", "calculateAngleDelta", "isRaycastHitBlock",
                    "playerCritReady", "findCrosshairTarget", "aaStickyTarget",
                    "aaLastAttackCooldown", "aaCurrOffsetX", "aaGoalOffsetX",
                    "aaNextOffsetShiftTime", "lastAttackTime", "currentAttackDelay",
                    "getAttackStrengthScaleMethod", "attackMethod",
                    "HitBoxesModule", "FakePlayerModule",
                    "GhostHandHelper", "GhostHandState", "TooltipOverlayRender",
                    "ghostHandEnabled", "ghostHandState"
                };
                for(const auto& member:info.names) {
                    if(kCheatMembers.contains(member)) {
                        Finding(path,"Detected mod ghost client member","Class "+name+" declares cheat field/method: "+member,Severity::Detect,hash);
                        break;
                    }
                }

                bool network=false;std::set<std::string> classValues(info.strings.begin(),info.strings.end());
                // Structural constant-pool method references, not text matches. This is
                // capability evidence only: dependencies/plugins also load extra code.
                bool urlLoader=false,loadClass=false,byteLoader=false,byteSource=false;
                std::string loaderEvidence;
                for(const auto& ref:info.methods) {
                    const bool url=ref.owner=="java/net/URLClassLoader" &&
                        (ref.name=="<init>"||ref.name=="newInstance"||ref.name=="addURL");
                    const bool load=(ref.owner=="java/net/URLClassLoader"||ref.owner=="java/lang/ClassLoader") && ref.name=="loadClass";
                    const bool define=(ref.owner=="java/lang/ClassLoader"||ref.owner=="java/lang/invoke/MethodHandles$Lookup"||
                        ref.owner=="sun/misc/Unsafe"||ref.owner=="jdk/internal/misc/Unsafe") &&
                        (ref.name=="defineClass"||ref.name=="defineHiddenClass"||ref.name=="defineAnonymousClass");
                    const bool source=(ref.owner=="java/net/URL"&&ref.name=="openStream")||
                        (ref.owner=="java/nio/file/Files"&&ref.name=="readAllBytes")||
                        (ref.owner=="java/util/jar/JarFile"&&ref.name=="getInputStream")||
                        (ref.owner=="java/util/zip/ZipInputStream"&&ref.name=="getNextEntry");
                    urlLoader|=url;loadClass|=load;byteLoader|=define;byteSource|=source;
                    if((url||load||define||source)&&loaderEvidence.size()<1500)
                        loaderEvidence+=ref.owner+"."+ref.name+ref.descriptor+"; ";
                }
                if(capabilityFindings<128&&((urlLoader&&loadClass)||(byteLoader&&byteSource))) {
                    ++capabilityFindings;
                    Finding(path,"Secondary code loading capability (review)","Class "+name+" references "+loaderEvidence+
                        "Static references can identify a loader even after a secondary JAR closes. They do not prove execution, identify the loaded payload, or confirm cheating.",Severity::Suspicious,hash);
                }

                // 6. AimAssist AST capability heuristic (including mouse GCD and changeLookDirection)
                bool hasDirectLook = classValues.contains("method_5872") || classValues.contains("changeLookDirection") ||
                                     classValues.contains("method_36456") || classValues.contains("method_36457") ||
                                     classValues.contains("setPitch") || classValues.contains("setYaw") ||
                                     classValues.contains("smoothAim") || classValues.contains("snapAim") ||
                                     classValues.contains("SmoothLook");
                // Evasion fix #10: Account for reflection/MethodHandle/Unsafe rotation modification
                bool hasReflectiveLook = (classValues.contains("java/lang/reflect/Method") ||
                                          classValues.contains("java/lang/invoke/MethodHandle") ||
                                          classValues.contains("sun/misc/Unsafe") ||
                                          classValues.contains("jdk/internal/misc/Unsafe")) &&
                                         (classValues.contains("class_746") || classValues.contains("ClientPlayerEntity") ||
                                          classValues.contains("EntityPlayerSP") || classValues.contains("AbstractClientPlayerEntity") ||
                                          classValues.contains("(FF)V") || classValues.contains("(F)V") ||
                                          classValues.contains("yaw") || classValues.contains("pitch") ||
                                          classValues.contains("field_70177_z") || classValues.contains("field_70125_A") ||
                                          classValues.contains("changeLookDirection"));
                bool modifiesLook = hasDirectLook || hasReflectiveLook;
                bool hasAngleMath = classValues.contains("atan2") || classValues.contains("toDegrees") ||
                                    classValues.contains("class_3532") || classValues.contains("wrapDegrees") ||
                                    classValues.contains("method_15393") || classValues.contains("method_15338");
                bool hasCombatContext = classValues.contains("method_18112") || classValues.contains("method_17742") ||
                                        classValues.contains("class_1657") || classValues.contains("class_1297") ||
                                        classValues.contains("gcdMin") || classValues.contains("getMouseGcd") ||
                                        classValues.contains("aaFov") || classValues.contains("aaSmooth") ||
                                        classValues.contains("aaDist") || classValues.contains("aaStickyTarget") ||
                                        classValues.contains("0.15000000596046448");
                if(modifiesLook && hasAngleMath && hasCombatContext) {
                    triggeredAimAssistPkgs.insert(pkg);
                    Finding(path,"Detected aim assist rotation logic","Class "+name+" combines player look direction modification with angle trigonometry, mouse GCD quantization, and entity targeting.",Severity::Detect,hash);
                }

                // 7. Triggerbot & AutoClicker AST capability heuristic
                bool hasAttackCooldown = classValues.contains("method_7261") || classValues.contains("getAttackCooldownProgress") ||
                                         classValues.contains("getAttackStrengthScale") || classValues.contains("getCooledAttackStrength") ||
                                         classValues.contains("func_184825_o");
                bool hasCrosshairOrHit = classValues.contains("class_3966") || classValues.contains("field_1765") ||
                                         classValues.contains("crosshairTarget") || classValues.contains("targetedEntity") ||
                                         classValues.contains("hitResult") || classValues.contains("crosshairPickEntity") ||
                                         classValues.contains("pointedEntity") || classValues.contains("field_71476_x") ||
                                         classValues.contains("objectMouseOver") || classValues.contains("field_147125_j") ||
                                         classValues.contains("field_1753") || classValues.contains("EntityHitResult");
                bool hasDirectAttack = classValues.contains("method_2918") || classValues.contains("method_6104") ||
                                       classValues.contains("method_23667") || classValues.contains("doAttack") ||
                                       classValues.contains("attackEntity") || classValues.contains("attack") ||
                                       classValues.contains("startAttack") || classValues.contains("field_1729") ||
                                       classValues.contains("attackMethod") || classValues.contains("func_78764_a") ||
                                       classValues.contains("func_147116_af") || classValues.contains("clickMouse") ||
                                       classValues.contains("swingHand") || classValues.contains("swingArm") ||
                                       classValues.contains("func_184609_a");
                bool hasKeySimulationAttack = (classValues.contains("attackKey") || classValues.contains("keyAttack") ||
                                               classValues.contains("field_1904") || classValues.contains("key.attack")) &&
                                              (classValues.contains("setPressed") || classValues.contains("wasPressed") ||
                                               classValues.contains("method_1428") || classValues.contains("method_1434") ||
                                               classValues.contains("setKeyPressed"));
                bool hasReflectiveAttack = (classValues.contains("java/lang/reflect/Method") ||
                                            classValues.contains("java/lang/invoke/MethodHandle") ||
                                            classValues.contains("sun/misc/Unsafe") ||
                                            classValues.contains("jdk/internal/misc/Unsafe")) &&
                                           (classValues.contains("interactionManager") || classValues.contains("field_1761") ||
                                            classValues.contains("gameMode") || classValues.contains("ClientPlayerInteractionManager") ||
                                            classValues.contains("class_636") || classValues.contains("attackMethod"));
                bool hasAttackAction = hasDirectAttack || hasKeySimulationAttack || hasReflectiveAttack;

                if(hasAttackCooldown && hasCrosshairOrHit && hasAttackAction) {
                    triggeredTriggerbotPkgs.insert(pkg);
                    Finding(path,"Detected triggerbot combat logic","Class "+name+" combines attack cooldown evaluation, crosshair target inspection, and entity attack triggering.",Severity::Detect,hash);
                } else if(hasCrosshairOrHit && (hasDirectAttack || hasKeySimulationAttack) && (classValues.contains("LivingEntity") || classValues.contains("class_1309"))) {
                    triggeredTriggerbotPkgs.insert(pkg);
                    Finding(path,"Detected target-triggered auto-attack logic","Class "+name+" inspects crosshair entity target and dispatches automated attacks without player manual click.",Severity::Detect,hash);
                }

                // 8. Reach & Hitbox Expander AST capability heuristic
                bool modifiesBoundingBox = classValues.contains("method_5829") || classValues.contains("getBoundingBox") || classValues.contains("method_1009");
                bool hasReflectiveReach = (classValues.contains("java/lang/reflect/Method") ||
                                           classValues.contains("java/lang/invoke/MethodHandle") ||
                                           classValues.contains("sun/misc/Unsafe") ||
                                           classValues.contains("jdk/internal/misc/Unsafe")) &&
                                          (classValues.contains("reach") || classValues.contains("box") ||
                                           classValues.contains("expand") || classValues.contains("interactionManager") ||
                                           classValues.contains("ClientPlayerInteractionManager") || classValues.contains("class_636"));
                bool modifiesReach = classValues.contains("getReachDistance") || classValues.contains("getExtendedReach") ||
                                     classValues.contains("reachDistance") || classValues.contains("reachAdjust") ||
                                     classValues.contains("ReachAdjust") || classValues.contains("setExpandHitboxEnabled") ||
                                     classValues.contains("mihb") || hasReflectiveReach;
                if((modifiesBoundingBox && modifiesReach) || classValues.contains("setExpandHitboxEnabled")) {
                    Finding(path,"Detected reach/hitbox expander logic","Class "+name+" contains entity bounding box expansion or reach distance modification.",Severity::Detect,hash);
                }



                // 10. ClickGUI & Module Framework detection (x_x, Pandora, Hellion)
                bool isXxCheat = name.find("crittcat/x_x/") != std::string::npos;
                bool isPandora = (name.find("pandora") != std::string::npos && (simple == "PandoraClientScreen" || simple == "ClickGuiScreen"));
                bool isHellion = (name.find("hellion") != std::string::npos && (simple == "HellionScreen" || simple == "ClickGuiScreen"));
                bool isHitboxCheat = (simple == "HitBoxesModule" || simple == "HitboxExpanderConfig") && (modifiesReach || modifiesBoundingBox);
                if (isXxCheat || isPandora || isHellion || isHitboxCheat) {
                    ++namingOnlyClasses;
                }

                // 11. String decrypter routine (array XOR with reflection)
                bool hasArrayDecrypter = classValues.contains("([II)Ljava/lang/String;") ||
                                         classValues.contains("(I[I)Ljava/lang/String;") ||
                                         simple == "StringCrypter" || simple == "StringRegistry";
                bool hasReflectiveOrCombat = classValues.contains("java/lang/reflect/Method") ||
                                             classValues.contains("findMethod") ||
                                             classValues.contains("attackMethod") ||
                                             classValues.contains("getAttackStrengthScaleMethod") ||
                                             classValues.contains("method_2918");
                if (hasArrayDecrypter && hasReflectiveOrCombat) {
                    Finding(path, "Detected mod string encryption routine", "Class " + name + " implements array-XOR string decryption routine to disguise cheat symbols", Severity::Detect, hash);
                }

                // 12. Mapper / In-Memory Class Injector Heuristic
                bool hasNativeLoading = (classValues.contains("load") || classValues.contains("loadLibrary")) &&
                    (classValues.contains("java/lang/System") || classValues.contains("java/lang/Runtime") ||
                     classValues.contains("com/sun/jna/Native") || classValues.contains("com/sun/jna/NativeLibrary") ||
                     classValues.contains("FreeLibrary") || classValues.contains("LdrUnloadDll"));
                bool hasBytecodeInjection = (classValues.contains("sun/misc/Unsafe") ||
                                             classValues.contains("jdk/internal/misc/Unsafe") ||
                                             classValues.contains("java/lang/invoke/MethodHandles$Lookup") ||
                                             classValues.contains("java/lang/ClassLoader")) &&
                    (classValues.contains("defineAnonymousClass") || classValues.contains("defineHiddenClass") ||
                     classValues.contains("defineClass") || classValues.contains("JVM_DefineClass") ||
                     classValues.contains("JVM_DefineClassWithSource"));
                bool hasHotSpotAttach = classValues.contains("com/sun/tools/attach/VirtualMachine") ||
                                        (classValues.contains("VirtualMachine") && (classValues.contains("attach") || classValues.contains("loadAgent")));

                if(hasNativeLoading&&hasBytecodeInjection){
                    hasMapperClass=true;
                    if(capabilityFindings<128){++capabilityFindings;
                        summary.notes.push_back("Context only: class "+name+" in "+path+
                            " references native-loading and class-definition APIs. Constant-pool co-occurrence does not establish calls, connected mapping behavior or injection; decoded method sites are reviewed separately.");}
                }
                if(hasHotSpotAttach&&capabilityFindings<128){++capabilityFindings;
                    summary.notes.push_back("Context only: class "+name+" in "+path+
                        " contains attach API text/references. A reference alone does not establish an attach request, target PID, agent loading or successful injection.");}
                const bool hasLogWipe=(classValues.contains("latest.log")||classValues.contains("debug.log"))&&
                    (classValues.contains("delete")||classValues.contains("deleteOnExit")||classValues.contains("deleteIfExists"));
                if(hasLogWipe&&capabilityFindings<128){++capabilityFindings;
                    summary.notes.push_back("Context only: class "+name+" in "+path+
                        " contains log-name and file-deletion references. Their presence does not establish that a log was deleted, which path was passed, or deliberate cleanup.");}

                unsigned combat=0,replacement=0,destruction=0;
                for(auto token:{"field_1692","method_2918","method_6104","class_1829","class_1743","method_7261"})if(classValues.contains(token))++combat;
                for(auto token:{"getCodeSource","java/io/FileOutputStream","openStream"})if(classValues.contains(token))++replacement;
                for(auto token:{"getProtectionDomain","getCodeSource","setLastModified","deleteOnExit","java/lang/ProcessBuilder"})if(classValues.contains(token))++destruction;
                if(capabilityFindings<128 && (replacement==3||destruction>=4||combat>=4)) {
                    ++capabilityFindings;
                    std::string evidence="Class "+name+" has ";
                    if(replacement==3)evidence+="origin lookup + output stream + openStream references; ";
                    if(destruction>=4)evidence+=std::to_string(destruction)+" file/process lifecycle references; ";
                    if(combat>=4)evidence+=std::to_string(combat)+" mapped combat API references; ";
                    Finding(path,"Mod capability combination (review)",evidence+"references are not proof of execution or cheating.",Severity::Suspicious,hash);
                }
                for(const auto& value:info.strings) {
                    matcher.Search(value,0,[&](int id,size_t offset){if(offset==0 && value.size()==UserSignatures[id].size() && !matches.contains(id))matches[id]=name;});
                    auto folded=lower(value);
                    for(const auto& [pattern,tool]:ObfuscatorMarkers)if(MatchesObfuscatorMarker(folded,pattern))markers.try_emplace(tool,name+" / marker: "+pattern);
                    if(value=="java/net/Socket"||value=="java/net/HttpURLConnection"||value=="java/net/URLConnection"||value=="javax/net/ssl/SSLSocket")network=true;
                }
                if(network)++networkClasses;
            } catch(const std::exception&) {++skipped;}
        }

        if(!cancel){
            std::map<CombatMethodKey,uint16_t> aliases;std::set<CombatMethodKey> ambiguous;
            for(const auto& c:combatClasses)for(const auto& a:c.aliases){const auto key=CombatKey(a.from);if(!aliases.emplace(key,a.role).second)ambiguous.insert(key);}
            for(const auto& key:ambiguous)aliases.erase(key);
            combatClassesReviewed+=combatClasses.size();const auto result=ReviewCombatArchive(combatClasses,aliases,combatBudget);combatStates+=result.states;
            if(result.attack)Finding(path,"Combat automation code pattern (review)","Decoded normal-edge instruction paths and statically resolved archive-local helper calls connect typed crosshair/entity selection, attack timing, a conditional branch and attack dispatch. Parsed Mixin invokers may resolve the dispatch. "
                "Unused constants, disconnected methods and ambiguous duplicate class/method definitions do not select the rule. This static pattern does not prove predicate data dependence, runtime dispatch, automatic execution or cheating; legitimate input/combat mods may match.",Severity::Suspicious,hash);
            if(result.rotation)Finding(path,"Aim-assist code pattern (review)","Decoded normal-edge paths and statically resolved archive-local helper calls connect entity enumeration, angle calculation, conditional flow and both yaw/pitch writes. "
                "This is a static targeting/rotation pattern, not proof of data dependence, execution or intent; legitimate camera and targeting mods may match.",Severity::Suspicious,hash);
        }
        bool strongFamily=FindKnownModArchive(hash)!=nullptr;
        for(size_t i=0;i<KnownModComponentCohorts.size();++i)strongFamily|=knownComponents.Complete(i);
        if(!cancel&&!strongFamily)for(const auto& family:familyClasses)if(familyDeclarations.contains(family))
            Finding(path,"Client-family declarations (review): "+family,"A complete parsed class internal name and a separate parsed JSON metadata declaration agree on a catalogued client-family namespace/identifier. This is naming corroboration, not verified feature implementation, loading, execution or cheating. Compatibility code, copied declarations and modified distributions require review.",Severity::Warning,hash);
        if(!cancel)for(size_t i=0;i<KnownModComponentCohorts.size();++i)if(knownComponents.Complete(i))
            Finding(path,std::string(KnownModComponentCohorts[i].name)+" code components identified (review)",
                "Three distinct, complete parsed feature classes in this archive exactly match independently reviewed published client components. "
                "Archive names, mod metadata and ZIP ordering/compression did not select the identity. This can identify retained reviewed content in repacked or disguised mods; it does not establish a past file replacement, loading, execution or cheating.",Severity::Suspicious,hash);
        if(!cancel&&replacementWithTimestamp&&cleanResource&&configReference&&
           (cleanupRoles&(JvmDeleteRequest|JvmGcRequest))==(JvmDeleteRequest|JvmGcRequest))
            Finding(path,"Mod archive restoration and cleanup code (review)",
                "Parsed reachable invocation sites include archive copying/writing and timestamp restoration in one method, plus deletion and garbage-collection requests in this archive; clean.jar and continuity_config.json references corroborate the supplied cleanup layout. This identifies static cleanup-capable code, not execution, a completed self-destruct, or the objects/files affected. Generic garbage collection, config deletion and filenames alone do not select this rule.",Severity::Suspicious,hash);
        if(!cancel&&reviewedCombat.Complete())
            Finding(path,"Reviewed disguised combat mod components (review)",
                "Three complete parsed class files in this archive exactly match the statically reviewed supplied combat-automation sample. "
                "Review confirmed automatic target attacks, target-directed look adjustment and their client event wiring. "
                "This identifies reviewed code content, not execution, successful injection or use in the selected game. "
                "Ordinary Continuity naming and generic combat/rotation API references do not select this rule.",Severity::Suspicious,hash);
        if(!cancel&&(dragoniteCohorts.Complete()||IsSuppliedDragoniteArchive(hash)))Finding(path,"Dragonite loader archive identified (review)",
            dragoniteCohorts.Complete()?"Five complete parsed class components in one archive share the loader namespace, typed device-authentication/download/memory-mount declarations and the supplied Dragonite markers. This identifies static loader content, not a valid license, successful download, class replacement, execution or cheating. Fabric ClassTweaker/AccessWidener classes alone do not match.":"Archive bytes exactly match the user-supplied Dragonite loader sample. This identifies the archive, not licensing, download, loading, execution or cheating.",Severity::Suspicious,hash);
        auto emitCohort=[&](const auto& cohort){
            ReviewExecutorArchiveCohort(cohort,containerScope->emitted,[&](const std::string& title,const std::string& evidence){
                Finding(path,title,evidence,Severity::Suspicious,hash);
            });
        };
        if(!cancel){
            for(const auto& cohort:executorCohorts.Findings())emitCohort(cohort);
            if(ownsContainerScope)for(const auto& cohort:containerScope->cohorts.Findings())emitCohort(cohort);
        }
        if(executorCohorts.limited||(ownsContainerScope&&containerScope->cohorts.limited))summary.notes.push_back("Executor cohort limit reached in "+path);
        if(nameFailures)summary.notes.push_back("Archive resource-name inspection incomplete in "+path+": "+std::to_string(nameFailures)+
            " unavailable/invalid names. Four-KiB name and eight-MiB name-table limits; truncated stat names were not substituted.");
        // 9. Cross-class capability evaluation (#9 remediation)
        for (const auto& [pkg, pVals] : packageValues) {
            if (pkg.empty()) continue;
            // Whitelist standard Minecraft/Fabric/Mojang/library packages
            if (pkg.starts_with("net/minecraft") || pkg.starts_with("net/fabricmc") ||
                pkg.starts_with("org/spongepowered") || pkg.starts_with("com/mojang") ||
                pkg.starts_with("cpw/mods/fml") || pkg.starts_with("net/neoforged") ||
                pkg.starts_with("org/objectweb") || pkg.starts_with("java/") ||
                pkg.starts_with("javax/") || pkg.starts_with("org/jetbrains") ||
                pkg.starts_with("caffeinemc") || pkg.starts_with("me/jellysquid")) continue;

            if (!triggeredAimAssistPkgs.contains(pkg)) {
                bool pModifiesLook = pVals.contains("method_5872") || pVals.contains("changeLookDirection") ||
                                     pVals.contains("method_36456") || pVals.contains("method_36457") ||
                                     pVals.contains("setPitch") || pVals.contains("setYaw") ||
                                     pVals.contains("smoothAim") || pVals.contains("snapAim") ||
                                     pVals.contains("SmoothLook");
                bool pAngleMath = pVals.contains("atan2") || pVals.contains("toDegrees") ||
                                  pVals.contains("class_3532") || pVals.contains("wrapDegrees") ||
                                  pVals.contains("method_15393") || pVals.contains("method_15338");
                bool pCombatCtx = pVals.contains("method_18112") || pVals.contains("method_17742") ||
                                  pVals.contains("class_1657") || pVals.contains("class_1297") ||
                                  pVals.contains("gcdMin") || pVals.contains("getMouseGcd") ||
                                  pVals.contains("aaFov") || pVals.contains("aaSmooth") ||
                                  pVals.contains("aaDist") || pVals.contains("aaStickyTarget") ||
                                  pVals.contains("0.15000000596046448");
                if (pModifiesLook && pAngleMath && pCombatCtx) {
                    Finding(path, "Detected cross-class aim assist logic (review)",
                            "Package " + pkg + " combines player look direction modification with angle math and entity targeting split across multiple classes.",
                            Severity::Suspicious, hash);
                }
            }

            if (!triggeredTriggerbotPkgs.contains(pkg)) {
                bool pAttackCooldown = pVals.contains("method_7261") || pVals.contains("getAttackCooldownProgress") ||
                                       pVals.contains("getAttackStrengthScale") || pVals.contains("getCooledAttackStrength") ||
                                       pVals.contains("func_184825_o");
                bool pCrosshairOrHit = pVals.contains("class_3966") || pVals.contains("field_1765") ||
                                       pVals.contains("crosshairTarget") || pVals.contains("targetedEntity") ||
                                       pVals.contains("hitResult") || pVals.contains("crosshairPickEntity") ||
                                       pVals.contains("pointedEntity") || pVals.contains("field_71476_x") ||
                                       pVals.contains("objectMouseOver") || pVals.contains("field_147125_j") ||
                                       pVals.contains("field_1753") || pVals.contains("EntityHitResult");
                bool pDirectAttack = pVals.contains("method_2918") || pVals.contains("method_6104") ||
                                     pVals.contains("method_23667") || pVals.contains("doAttack") ||
                                     pVals.contains("attackEntity") || pVals.contains("attack") ||
                                     pVals.contains("startAttack") || pVals.contains("field_1729") ||
                                     pVals.contains("attackMethod") || pVals.contains("func_78764_a") ||
                                     pVals.contains("func_147116_af") || pVals.contains("clickMouse") ||
                                     pVals.contains("swingHand") || pVals.contains("swingArm") ||
                                     pVals.contains("func_184609_a");
                bool pKeyAttack = (pVals.contains("attackKey") || pVals.contains("keyAttack") ||
                                   pVals.contains("field_1904") || pVals.contains("key.attack")) &&
                                  (pVals.contains("setPressed") || pVals.contains("wasPressed") ||
                                   pVals.contains("method_1428") || pVals.contains("method_1434") ||
                                   pVals.contains("setKeyPressed"));
                bool pReflAttack = (pVals.contains("java/lang/reflect/Method") ||
                                    pVals.contains("java/lang/invoke/MethodHandle") ||
                                    pVals.contains("sun/misc/Unsafe") ||
                                    pVals.contains("jdk/internal/misc/Unsafe")) &&
                                   (pVals.contains("interactionManager") || pVals.contains("field_1761") ||
                                    pVals.contains("gameMode") || pVals.contains("ClientPlayerInteractionManager") ||
                                    pVals.contains("class_636") || pVals.contains("attackMethod"));
                if (pAttackCooldown && pCrosshairOrHit && (pDirectAttack || pKeyAttack || pReflAttack)) {
                    summary.notes.push_back("Context only: package " + pkg + " in " + path +
                        " references cooldown, targeting and attack APIs across separate classes. No connected control flow or automatic attack behavior was established.");
                }
            }
        }
        if (hasEmbeddedNative && (hasEmbeddedMod || hasMapperClass)) {
            summary.notes.push_back("Context only: native bytes and a secondary archive/class-loading reference coexist in "+path+
                ". Bundled native libraries and nested dependencies can be legitimate; no connected mapping/injection behavior was established.");
        }
        static const std::set<std::string> kDefiniteCheatSignatures = {
            "AimAssist", "TriggerBot", "AutoTotem", "AnchorTweaks", "AutoCrystal",
            "AutoHitCrystal", "AutoPot", "AutoDoubleHand", "InventoryTotem",
            "LegitTotem", "PingSpoof", "SelfDestruct", "ShieldBreaker",
            "ShieldDisabler", "SilentAim", "Wtap", "FakeLag", "AntiMissClick",
            "LagReach", "PopSwitch", "AirAnchor",
            "HoverTotem", "AutoClicker", "HitBoxes", "catlean"
        };
        for(const auto& [id,entry]:matches) {
            summary.notes.push_back("Informational mod string: "+UserSignatures[id]+" in "+path+" / "+entry+". Generic text alone is not a finding.");
            if(kDefiniteCheatSignatures.contains(UserSignatures[id])) {
                Finding(path,"Detected mod cheat signature: "+UserSignatures[id],"Class "+entry+" contains confirmed cheat signature: "+UserSignatures[id],Severity::Detect,hash);
            }
        }
        if((classCount>=20&&shortClasses*100/classCount>=70)||(memberCount>=60&&shortMembers*100/memberCount>=75))
            Finding(path,"Possible obfuscation: dense short-name pattern",std::to_string(shortClasses)+"/"+std::to_string(classCount)+" classes and "+std::to_string(shortMembers)+"/"+std::to_string(memberCount)+" members have 1-2 byte names. Examples: "+shortEvidence+"Heuristic only; libraries may legitimately match.",Severity::Suspicious,hash);
        for(const auto& [tool,evidence]:markers)Finding(path,"Possible obfuscator reference: "+tool,evidence+"; a reference is not proof that this tool protected the mod.",Severity::Suspicious,hash);
        if(namingOnlyClasses) summary.notes.push_back("Context only: " + std::to_string(namingOnlyClasses) +
            " classes in " + path + " match package/UI naming heuristics. Names alone do not establish cheat behavior; these are not findings.");
        if(networkClasses)summary.notes.push_back(path+": "+std::to_string(networkClasses)+" classes reference networking APIs (informational only).");
    }
};
} // mod_review
using namespace mod_review;
__declspec(noinline) std::vector<std::filesystem::path> DiscoverModPaths(const std::string& commandLine, HANDLE process) {
    int argc=0;auto argv=CommandLineToArgvW(Wide(commandLine).c_str(),&argc);
    std::set<std::filesystem::path> found;
    std::filesystem::path cwd;

    if (process) {
        using NtQIP_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        static auto NtQIP = reinterpret_cast<NtQIP_t>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"));
        if (NtQIP) {
            struct PBI {
                PVOID ExitStatus, PebBaseAddress, AffinityMask, BasePriority, UniqueProcessId, InheritedFromUniqueProcessId;
            } pbi{};
            ULONG retLen = 0;
            if (NtQIP(process, 0, &pbi, sizeof(pbi), &retLen) == 0 && pbi.PebBaseAddress) {
                PVOID procParams = nullptr;
                SIZE_T br = 0;
                if (ReadProcessMemory(process, reinterpret_cast<BYTE*>(pbi.PebBaseAddress) + 0x20, &procParams, sizeof(procParams), &br) && procParams) {
                    struct RemoteUStr { USHORT Length, MaximumLength; PVOID Buffer; } us{};
                    // CurrentDirectory.DosPath is at procParams + 0x38 in RTL_USER_PROCESS_PARAMETERS
                    if (ReadProcessMemory(process, reinterpret_cast<BYTE*>(procParams) + 0x38, &us, sizeof(us), &br) && us.Buffer && us.Length > 0 && us.Length < 32766) {
                        std::wstring w(us.Length / sizeof(wchar_t), L'\0');
                        if (ReadProcessMemory(process, us.Buffer, w.data(), us.Length, &br)) {
                            while (!w.empty() && (w.back() == L'\\' || w.back() == L'/')) w.pop_back();
                            cwd = w;
                        }
                    }
                }
            }
        }
    }

    if(argv) {
        auto launchArgs=JavaLauncherPrefix(std::vector<std::wstring>(argv,argv+argc),true);
        for(const auto& agent:StartupAgents(launchArgs)) if(agent.file&&agent.kind==L"javaagent") {
            std::filesystem::path file(agent.path);
            if(file.is_relative()&&!cwd.empty())file=cwd/file;
            if(file.is_absolute())found.insert(file);
        }
        for(int i=1;i<argc;++i) {
            std::wstring arg=argv[i],value;
            if(arg==L"--gameDir"&&i+1<argc)value=argv[++i];
            else if(arg.starts_with(L"--gameDir="))value=arg.substr(10);
            else if(arg.starts_with(L"-Dfabric.gameDir="))value=arg.substr(17);
            if(!value.empty()) {
                std::filesystem::path dir(value);
                if(dir.is_relative() && !cwd.empty()) dir = cwd / dir;
                if(dir.filename() == L"mods") {
                    found.insert(dir);
                } else {
                    found.insert(dir / L"mods");
                }
            }
        }
        LocalFree(argv);
    }

    if (!cwd.empty()) {
        std::error_code ec;
        std::filesystem::path cwdMods = cwd / L"mods";
        if (std::filesystem::is_directory(cwdMods, ec)) found.insert(cwdMods);
    }

    if(process) {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
        const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

        wchar_t driveBuf[512] = {0};
        std::vector<std::pair<std::wstring, std::wstring>> deviceMap;
        if (GetLogicalDriveStringsW(512, driveBuf)) {
            for (const wchar_t* d = driveBuf; *d; d += wcslen(d) + 1) {
                std::wstring drive = d;
                if (drive.ends_with(L"\\")) drive.pop_back();
                wchar_t devName[MAX_PATH] = {0};
                if (QueryDosDeviceW(drive.c_str(), devName, MAX_PATH)) {
                    deviceMap.emplace_back(devName, drive);
                }
            }
        }

        while (addr < maxAddr) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
            if (mbi.State == MEM_COMMIT && (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE)) {
                wchar_t mappedPath[MAX_PATH] = {0};
                if (GetMappedFileNameW(process, mbi.BaseAddress, mappedPath, MAX_PATH) > 0) {
                    std::wstring wMapped = mappedPath;
                    std::wstring lowerMapped = wMapped;
                    for (auto& c : lowerMapped) c = static_cast<wchar_t>(towlower(c));
                    if (lowerMapped.ends_with(L".jar")) {
                        std::wstring dosPath = wMapped;
                        for (const auto& [dev, drv] : deviceMap) {
                            if (wMapped.starts_with(dev)) {
                                dosPath = drv + wMapped.substr(dev.size());
                                break;
                            }
                        }
                        std::filesystem::path jarFile(dosPath);
                        std::error_code ec;
                        if (std::filesystem::exists(jarFile, ec) && std::filesystem::is_regular_file(jarFile, ec)) {
                            found.insert(jarFile);
                        }
                    }
                }
            }
            if (mbi.RegionSize == 0) break;
            addr += mbi.RegionSize;
        }

        if (found.empty()) {
            if (!cwd.empty()) {
                std::error_code ec;
                std::filesystem::path p1 = cwd / L"mods";
                std::filesystem::path p2 = cwd / L".minecraft" / L"mods";
                if (std::filesystem::is_directory(p1, ec)) found.insert(p1);
                else if (std::filesystem::is_directory(p2, ec)) found.insert(p2);
            }
            if (found.empty()) {
                wchar_t appdata[MAX_PATH] = {0};
                if (GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH)) {
                    std::filesystem::path appdataPath(appdata);
                    std::error_code ec;
                    std::filesystem::path defaultMods = appdataPath / L".minecraft" / L"mods";
                    if (std::filesystem::is_directory(defaultMods, ec)) {
                        found.insert(defaultMods);
                    }
                }
            }
        }
    }

    return {found.begin(),found.end()};
}
__declspec(noinline) void LowerModCandidateBytes(std::string& bytes) {
    for (auto& c : bytes) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

__declspec(noinline) void ReviewModFile(const std::filesystem::path& file,bool metadata,const std::atomic<bool>& cancel,Analyzer& analyzer,ScanSummary& summary,std::set<std::filesystem::path>& seen,std::vector<std::pair<std::filesystem::path,unsigned>>& manifestPending,std::map<std::filesystem::path,unsigned>& manifestDepth,size_t& manifestReferences,size_t& manifestUnavailable) {
        if(cancel)return;
        try {
            auto canonical=std::filesystem::absolute(std::filesystem::path(LocalArchiveSpelling(file))).lexically_normal();
            if(!seen.insert(canonical).second)return;
            std::string bytes,readFailure;
            if(!ReadLocalArchive(canonical,std::min<size_t>(128*1024*1024,analyzer.inputBudget),bytes,readFailure,cancel)){
                ++analyzer.skipped;summary.notes.push_back("Archive/file inspection unavailable: "+Utf8(file)+"; "+readFailure);return;
            }
            analyzer.inputBudget-=bytes.size();
            auto suffix=file.extension().wstring();for(auto& c:suffix)if(c>=L'A'&&c<=L'Z')c+=32;
            if((suffix==L".jar"||suffix==L".zip")&&manifestReferences<64){
                Zip container(bytes);
                if(container.open){
                    const int index=mz_zip_reader_locate_file(&container.zip,"META-INF/MANIFEST.MF",nullptr,0);
                    mz_zip_archive_file_stat stat{};
                    if(index>=0&&mz_zip_reader_file_stat(&container.zip,index,&stat)){
                        if(stat.m_uncomp_size>65536)++manifestUnavailable;
                        else {
                            std::string manifest(static_cast<size_t>(stat.m_uncomp_size),0);
                            if(mz_zip_reader_extract_to_mem(&container.zip,index,manifest.data(),manifest.size(),0)){
                                const auto refs=LocalManifestReferences(manifest);manifestUnavailable+=refs.unavailable;
                                const auto depth=manifestDepth[canonical];
                                for(const auto& reference:refs.references){
                                    if(depth>=2||manifestReferences>=64){++manifestUnavailable;continue;}
                                    auto linked=(canonical.parent_path()/Wide(reference.path)).lexically_normal();auto spelling=linked.wstring();
                                    if(spelling.size()<3||spelling[1]!=L':'||GetDriveTypeW(spelling.substr(0,3).c_str())!=DRIVE_FIXED){++manifestUnavailable;continue;}
                                    ++manifestReferences;auto identity=std::filesystem::absolute(linked).lexically_normal();
                                    if(seen.count(identity)||manifestDepth.count(identity))continue;
                                    manifestDepth[identity]=depth+1;manifestPending.push_back({linked,depth+1});
                                    summary.notes.push_back("Manifest "+reference.attribute+" archive reference: "+Utf8(file)+" -> "+Utf8(linked)+". Current referenced archive is inspected; declaration does not prove loading or injection.");
                                }
                            }else ++manifestUnavailable;
                        }
                    }
                }
            }

            // Check for PE binary (starts with 'MZ')
            if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0x4D && static_cast<unsigned char>(bytes[1]) == 0x5A) {
                std::string ext = file.extension().string();
                for (auto& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                const auto hash = Sha256(bytes);
                const auto executors=InspectEmbeddedExecutors(bytes,cancel);
                for(const auto& archive:executors.findings){
                    std::string components;for(const auto& component:archive.components)components+=component+"; ";
                    analyzer.Finding(Utf8(file),archive.relocated?"Java executor agent components inside executable (review)":"Vora executor components inside executable (review)",
                        "Complete ZIP at file offset "+std::to_string(archive.offset)+", length "+std::to_string(archive.size)+
                        " in a validated PE contains independently parsed executor components: "+components+
                        "Typed declarations and reachable calls were checked. Container filename and signature status were not used. This identifies current file content, not execution, agent attachment or injection into Minecraft.",Severity::Suspicious,hash);
                }
                if(executors.limited)summary.notes.push_back("Embedded executor inspection reached its archive/class/byte limits in "+Utf8(file));

                if (ext == ".jar") {
                    analyzer.Finding(Utf8(file),
                        "Native content under archive extension (context)",
                        "File '" + Utf8(file) + "' has a .jar extension and an MZ prefix. The prefix and extension alone do not establish a valid PE, a DLL, loading or intent.",
                        Severity::Detect, hash);
                } else {
                    std::string filename = file.filename().string();
                    for (auto& c : filename) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    std::string lowerBytes = bytes;
                    LowerModCandidateBytes(lowerBytes);
                    // Paths and filenames never suppress content review. Generic
                    // JNI/agent/auth APIs are capabilities, not client identities.
                    static const char* const kClientStrings[] = {
                        "vape", "driplite", "drip_", "slinky", "dreamclient", "entropy",
                        "kuraclient", "ravenbplus", "doomsday", "autoclicker", "aimassist",
                        "crystalaura", "silentaim", "killaura", "velocityspoof", "reachadjust", "customreach"
                    };
                    std::string clientSig;
                    for (const auto* sig : kClientStrings) {
                        if (lowerBytes.find(sig) != std::string::npos) { clientSig=sig;break; }
                    }
                    if (!clientSig.empty()) {
                        analyzer.Finding(Utf8(file),
                            "Native client indicator in mod/profile file (review): " + clientSig,
                            "Current MZ-prefixed file contains static client marker '" + clientSig +
                            "'. Filename/directory trust was not used. Text can be unused or coincidental; this does not validate PE structure, loading, injection or cheating.",
                            Severity::Suspicious, hash);
                    } else {
                        summary.notes.push_back("Context only: MZ-prefixed native candidate in mod/profile scope: " + Utf8(file) +
                            ". Native libraries and JNI/agent capabilities alone do not establish injection or cheating.");
                    }
                }
                return;
            }
            analyzer.Archive(bytes,Utf8(file),0,metadata);
        }catch(const std::exception&){++analyzer.skipped;}
}

__declspec(noinline) void ScanMods(const std::string& commandLine,ScanSummary& summary,const std::atomic<bool>& cancel,HANDLE process,const RuntimeJarInventory* earlier,const std::vector<std::filesystem::path>* launchArchives) {
    auto paths=DiscoverModPaths(commandLine,process);
    if(launchArchives){paths.insert(paths.begin(),launchArchives->begin(),launchArchives->end());summary.notes.push_back("Added "+std::to_string(launchArchives->size())+" target-specific environment/argument-file and class-path archive references. These are prioritized before general folders; current files are inspected and launch-time contents/execution remain unverified.");}
    const auto runtime=DiscoverOpenJars(process,cancel);
    paths.insert(paths.end(),runtime.paths.begin(),runtime.paths.end());
    summary.notes.insert(summary.notes.end(),runtime.notes.begin(),runtime.notes.end());
    if(earlier) {
        if(runtime.created && earlier->pid==runtime.pid && earlier->created==runtime.created) {
            ReviewRuntimeArchiveReplacement(process,*earlier,runtime,summary,cancel);
            paths.insert(paths.end(),earlier->paths.begin(),earlier->paths.end());
            summary.notes.insert(summary.notes.end(),earlier->notes.begin(),earlier->notes.end());
            summary.notes.push_back("Retained "+std::to_string(earlier->paths.size())+" archive paths from the scan-start snapshot of this process. Files are reopened now and may have changed; a retained path does not establish current loading.");
        } else summary.notes.push_back("Earlier runtime archive inventory rejected: process identity unavailable or mismatched.");
    }
    summary.notes.push_back("Mod scope: startup Java-agent archives, instance mods directories, live JVM memory-mapped JARs, and open archive handles in the selected process. Already-closed and memory-only payloads may be unavailable; loader capabilities are review evidence, not confirmed cheats.");
    if(paths.empty()){summary.activity.push_back({"mod_archives","unavailable",0});summary.notes.push_back("Mod paths could not be resolved from Java launch arguments or active process; mod inspection was not completed.");return;}
    Analyzer analyzer(summary,cancel);
    std::set<std::filesystem::path> seen;
    std::vector<std::pair<std::filesystem::path,unsigned>> manifestPending;
    std::map<std::filesystem::path,unsigned> manifestDepth;
    size_t manifestReferences=0,manifestUnavailable=0;
    auto inspect=[&](const std::filesystem::path& file,bool metadata){
        ReviewModFile(file,metadata,cancel,analyzer,summary,seen,manifestPending,manifestDepth,manifestReferences,manifestUnavailable);
    };
    for(const auto& path:paths) {
        if(cancel)break;
        auto extension=path.extension().wstring();for(auto& c:extension)if(c>=L'A'&&c<=L'Z')c+=32;
        if(extension==L".jar"||extension==L".zip"||extension==L".exe"){inspect(path,false);continue;}
        std::error_code error;
        if(std::filesystem::is_directory(path,error)) {
            summary.notes.push_back("Mod folder inspected: "+Utf8(path)+" (folder contents are candidates, not proof all are loaded)");
            for(std::filesystem::directory_iterator it(path,error),end;!error&&it!=end;it.increment(error)) {
                if(cancel)break;
                if(seen.size()>=512){++analyzer.skipped;break;}
                auto extension=it->path().extension().wstring();
                for(auto& ch:extension)ch=static_cast<wchar_t>(towlower(ch));
                if(extension==L".jar" || extension==L".dll" || extension==L".exe")inspect(it->path(),false);
            }
            // Check adjacent profile directory and natives folder for DLLs
            std::filesystem::path parent = path.parent_path();
            if (!parent.empty() && parent != path) {
                std::filesystem::path nativesDir = parent / L"natives";
                if (std::filesystem::is_directory(nativesDir, error)) {
                    for (std::filesystem::directory_iterator nit(nativesDir, error), nend; !error && nit != nend; nit.increment(error)) {
                        if (cancel) break;
                        auto next = nit->path().extension().wstring();
                        for (auto& ch : next) ch = static_cast<wchar_t>(towlower(ch));
                        if (next == L".dll" || next == L".jar") inspect(nit->path(), false);
                    }
                }
                for (std::filesystem::directory_iterator pit(parent, error), pend; !error && pit != pend; pit.increment(error)) {
                    if (cancel) break;
                    if (std::filesystem::is_regular_file(pit->path(), error)) {
                        auto pext = pit->path().extension().wstring();
                        for (auto& ch : pext) ch = static_cast<wchar_t>(towlower(ch));
                        if (pext == L".dll") inspect(pit->path(), false);
                    }
                }
            }
            if(error)++analyzer.skipped;
        } else if(std::filesystem::is_regular_file(path,error))inspect(path,false);
        else summary.notes.push_back("Mod location unavailable: "+Utf8(path));
    }
    for(size_t i=0;i<manifestPending.size()&&!cancel&&i<64;++i){const auto linked=manifestPending[i].first;inspect(linked,false);}
    summary.notes.push_back("Manifest-linked archive review: "+std::to_string(manifestReferences)+" references considered, "+std::to_string(manifestUnavailable)+" unavailable/unsupported/limited. Local relative JAR/ZIP references only; depth two, 64-reference and existing input/decompression limits. Missing or changed files do not establish absence of loading.");
    summary.notes.push_back("Embedded PNG payload review: "+std::to_string(analyzer.containerImages)+" images, "+std::to_string(analyzer.containerIncomplete)+
        " incomplete/skipped observations. Separate referenced/ordinary pools each allow 128 images/one second/32 MiB decoded bytes; ordinary work is capped at 16 images per archive. "
        "Ordinary resources cannot consume reserved class-reference review work. Each input is at most 8 MiB, 1024 chunks and 100 ms. "
        "Supports IEND trailing bytes, same-type ancillary chunks, strict complete base64 text, compressed PNG text and inflated IDAT streams. "
        "Does not reconstruct arbitrary separate files, PNG filters/pixel-channel encodings, encryption or truncated/unsupported payloads. Findings describe static structure, not actual injection.");
    summary.notes.push_back("Compressed archive-resource review: "+std::to_string(analyzer.compressedResources)+" streams, "+std::to_string(analyzer.compressedIncomplete)+
        " invalid/unsupported/limited observations. Complete gzip CRC/size or zlib checksum verification required; only decoded ZIP content is reviewed. No compression-only finding. Eight-MiB stream/output, 32-MiB total decoded bytes, 64 streams, one-second work and existing recursion limits. Unsupported data is not a clean result.");
    summary.notes.push_back("Archive directory data review: "+std::to_string(analyzer.directoryDataEntries)+
        " data-bearing entries marked as directories could not be inspected with this ZIP reader. Directory metadata alone is not a cheat finding; nonempty directory entries are coverage gaps, not clean content.");
    summary.notes.push_back("Archive resource-prefix review: "+std::to_string(analyzer.prefixProbes)+
        " otherwise-unclassified resources probed, "+std::to_string(analyzer.referencedProbes)+" prioritized by class string references; "+
        std::to_string(analyzer.referencedSelections)+" reference selections, "+std::to_string(analyzer.prefixUnavailable)+" prefix reads unavailable. "
        "8192-total/128-ordinary-per-archive/64-reference-per-archive/two-second accumulated probe-work bounds"+
        (analyzer.prefixLimited?std::string(" reached; coverage incomplete"):std::string(""))+
        ". Full class entries are processed first, then exact root/package-relative CONSTANT_String resource candidates receive priority. "
        "References do not prove access or loading. Four-byte magic selects candidates; full bounded extraction/CRC checks precede analysis. Computed/encoded references, changed/deleted/encrypted/oversized resources and exhausted budgets remain gaps.");
    summary.notes.push_back("Base64 archive-resource review: "+std::to_string(analyzer.base64Archives)+" streams considered. A framing hint selects full strict Base64 decoding and normal ZIP/class validation; encoding alone never emits a finding. 64 resource streams, two-MiB decoded stream and shared 32-MiB encoded-input/recursion bounds. Class literals/constant builders may also contain complete archives, possibly unused; decoding does not establish loading or invocation.");
    summary.notes.push_back("Encoded class payload review: "+std::to_string(analyzer.encodedInputs)+" literal/constructed strings inspected, "+std::to_string(analyzer.encodedIncomplete)+
        " limited observations. Complete strict Base64 and native-file section validation required. Only literal-only typed StringBuilder/StringBuffer chains without internal branch/handler entries are reconstructed. "
        "Bounds: 16 MiB construction work, 16 MiB separate builder-only bytecode, 32 MiB encoded input, 256 parts/2 MiB per string, 32 strings/4 MiB per method. Native or archive Base64 prefixes select candidates; UTF8 constant references are deduplicated before copying. "
        "Computed keys, fields/locals, arbitrary arrays, invokedynamic concatenation and encrypted payloads remain gaps. Static content does not establish invocation or injection.");
    summary.notes.push_back("Instruction-based archive review: "+std::to_string(analyzer.codeInspected)+" candidate methods decoded, "+
        std::to_string(analyzer.codeUnavailable)+" unavailable/limited; 32 MiB aggregate code and 128-review limits. Only direct typed invocation sites with normal branch reachability and exception edges from reached protected instructions are considered. Reflection, invokedynamic resolution, data flow and actual execution are not established.");
    summary.notes.push_back("Nested resource-envelope review: "+std::to_string(analyzer.envelopeInputs)+" candidates, "+std::to_string(analyzer.envelopeIncomplete)+" incomplete. Decoded content is inspected independently; unavailable content is not a clean result.");
    summary.notes.push_back("Combat instruction-pattern review: "+std::to_string(analyzer.combatClassesReviewed)+" classes, "+std::to_string(analyzer.combatStates)+" path states, "+std::to_string(analyzer.combatBudget.limited)+
        " limited/unavailable observations. Separate eight-MiB expanded storage, 200000 instructions/states, 400000 edges, 16384 events and 2048 methods; per archive 256 classes/131072 path states and per class 128 methods. "
        "Four nested statically resolved archive-local calls; normal edges only. Parsed client-target Mixin/Invoker declarations can resolve interface bridges; declarations do not establish Mixin application. "
        "Only classes with recognized typed API references or parsed Mixin declarations are retained. Relay-only helper classes, unresolved virtual/interface dispatch, reflection, exception-only paths, symbolic stack/data-flow verification and runtime invocation remain gaps. Input/accessibility, camera and legitimate combat mods can contain these patterns. Exhaustion is incomplete coverage, not clean content.");
    summary.notes.push_back("Context-only mod naming/capability matches retained: "+std::to_string(analyzer.contextMatches)+", "+std::to_string(analyzer.contextOmitted)+" omitted by the 512-detail cap. This cap does not suppress structural payload/identity findings.");
    const bool limited=analyzer.skipped||manifestUnavailable||analyzer.codeUnavailable||analyzer.combatBudget.limited||analyzer.encodedIncomplete||analyzer.compressedIncomplete||analyzer.containerIncomplete||analyzer.directoryDataEntries||analyzer.prefixLimited;
    summary.activity.push_back({"mod_archives",cancel?"unavailable":limited?"limited":"observed",analyzer.archives});
    summary.notes.push_back("Nested archive coverage: maximum six embedded levels; 512 archives and shared 512 MiB extraction budget. Depth-limited entries: "+std::to_string(analyzer.nestedDepthLimited)+". Ordinary nested libraries are not cheat findings.");
    summary.notes.push_back("Mod Analyzer: evaluated "+std::to_string(analyzer.archives)+" mod archives, "+std::to_string(analyzer.classes)+" class files, "+std::to_string(analyzer.skipped)+" skipped/unreadable items. Static bytecode decompilation; no mod code executed.");
}
}
