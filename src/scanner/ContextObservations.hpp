#pragma once
#include "scanner/MemoryScanner.hpp"
#include <algorithm>
namespace scanner {
struct TcpObservation {
    uint32_t pid, state, localAddress, localPort, remoteAddress, remotePort;
};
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
}
