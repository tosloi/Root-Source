#pragma once
#include "scanner/MemoryScanner.hpp"
#include <algorithm>
#include <array>
namespace scanner {
struct TcpObservation {
    uint32_t pid, state, localAddress, localPort, remoteAddress, remotePort;
};
struct Tcp6Observation {
    std::array<unsigned char,16> localAddress{},remoteAddress{};
    uint32_t localScope{},remoteScope{},localPort{},remotePort{},state{},pid{};
};
inline bool IsLoopback6(const std::array<unsigned char,16>& address) {
    const bool prefix=std::all_of(address.begin(),address.begin()+10,[](auto b){return b==0;});
    if(!prefix) return false;
    if(address[10]==255&&address[11]==255) return address[12]==127;
    return address[10]==0&&address[11]==0&&address[12]==0&&address[13]==0&&address[14]==0&&address[15]==1;
}
inline bool IsExactLoopbackPeer6(uint32_t targetPid,const Tcp6Observation& target,const Tcp6Observation& peer) {
    return target.pid==targetPid&&peer.pid&&peer.pid!=targetPid&&target.state==5&&peer.state==5&&
        IsLoopback6(target.localAddress)&&IsLoopback6(target.remoteAddress)&&
        target.localAddress==peer.remoteAddress&&target.remoteAddress==peer.localAddress&&
        target.localScope==peer.remoteScope&&target.remoteScope==peer.localScope&&
        target.localPort==peer.remotePort&&target.remotePort==peer.localPort;
}
// Addresses and ports are in the native GetExtendedTcpTable representation.
inline bool IsExactLoopbackPeer(uint32_t targetPid,const TcpObservation& target,const TcpObservation& peer) {
    return target.pid==targetPid && peer.pid && peer.pid!=targetPid &&
        target.state==5 && peer.state==5 &&
        (target.localAddress&255)==127 && (target.remoteAddress&255)==127 &&
        target.localAddress==peer.remoteAddress && target.remoteAddress==peer.localAddress &&
        target.localPort==peer.remotePort && target.remotePort==peer.localPort;
}
inline void RecordContextObservation(ScanSummary& summary,const std::string& observation) {
    const auto note="Context only: "+observation+" No injection or cheating conclusion is established by this observation.";
    if(std::find(summary.notes.begin(),summary.notes.end(),note)==summary.notes.end())summary.notes.push_back(note);
}
// Lack of attribution is diagnostic context, never positive evidence of cheating.
inline void RecordNonVerdictObservation(ScanSummary& summary, Detection observation) {
    RecordContextObservation(summary, observation.message);
#ifdef ROOT_TECHNICAL_REPORT
    summary.technicalObservations.push_back(std::move(observation));
#endif
}
inline bool SparseMemoryTextOnly(const Detection& d){
    return d.sourceFile.empty()&&d.evidence.empty()&&d.address&&d.message.starts_with("Obfuscated cheat string (delimited / sparse): ");
}
inline void RecordRunHistoryText(ScanSummary& summary,const std::string& command,bool missingFile=false){
    RecordContextObservation(summary,"Run-dialog history reference: "+command+
        (missingFile?". The referenced executable is currently missing; the history does not establish successful execution, deletion time, an injector or deliberate cleanup":". A name/word match anywhere in this history text does not establish what ran or identify a cheat"));
}
__declspec(noinline) inline bool RecordValidatedJavaWriter(ScanSummary& summary,uint32_t sourcePid,uint64_t sourceBorn,
        uint64_t sourceRecheckedBorn,uint64_t targetBorn,uint64_t duplicatedTargetBorn,uint32_t duplicatedTargetPid,
        uint32_t rights,const std::string& image) {
    if(!summary.pid||!sourcePid||sourcePid==summary.pid||!sourceBorn||sourceBorn!=sourceRecheckedBorn||
       !targetBorn||targetBorn!=duplicatedTargetBorn||duplicatedTargetPid!=summary.pid||(rights&0x28)!=0x28||image.empty())return false;
    const auto before=summary.notes.size();
    RecordContextObservation(summary,"Executable '"+image+"', owner PID "+std::to_string(sourcePid)+", creation ticks "+std::to_string(sourceBorn)+
        " holds a process handle with VM_WRITE and VM_OPERATION rights. A duplicated handle independently resolves to selected Java PID "+
        std::to_string(summary.pid)+" with matching creation ticks "+std::to_string(targetBorn)+
        "; owner lifetime was rechecked. Names, directories, ports and payload strings were not used. This proves live write capability, not that memory was written or a cheat injected. Launchers, debuggers and diagnostics may also hold these rights.");
    return summary.notes.size()!=before;
}
__declspec(noinline) inline void RecordUnlistedImage(ScanSummary& summary,uintptr_t base,const std::string& path,
                                bool executable,bool stable) {
    if(!executable||!stable)return;
    Detection d;d.message="Executable image absent from loader inventory (review)";
    d.severity=Severity::Suspicious;d.hits=1;d.address=d.baseAddress=base;d.sourceFile=path;
    d.evidence="An image mapping with committed executable pages is absent from the captured loader inventory and remains image-backed on recheck. "
        "Paths and cheat-name strings were not used to suppress this observation. Concurrent loading and custom loaders are possible; this does not prove deliberate unlinking or cheating.";
    summary.detections.push_back(std::move(d));
}
inline void RecordNativeModuleObservation(ScanSummary& summary,const std::string& path) {
    RecordContextObservation(summary,
        "Third-party native module loaded in the selected Java process: " + path +
        ". Its location alone does not distinguish a JNI library, capture hook, or cheat.");
}
}
