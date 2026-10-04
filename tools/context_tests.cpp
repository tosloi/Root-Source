#include "scanner/ContextObservations.hpp"
#include <stdexcept>
#include <iostream>
int main() {
    auto expect=[](bool ok){if(!ok)throw std::runtime_error("Context attribution regression");};
    using scanner::TcpObservation;
    TcpObservation java{2124,5,0x0100007f,100,0x0100007f,200};
    TcpObservation launcher{3333,5,0x0100007f,200,0x0100007f,100};
    expect(scanner::IsExactLoopbackPeer(2124,java,launcher));
    auto wrong=launcher;wrong.remotePort=999;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    wrong=launcher;wrong.localAddress=0x0200007f;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    wrong=launcher;wrong.state=2;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    wrong=launcher;wrong.pid=2124;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    expect(!scanner::IsExactLoopbackPeer(9999,java,launcher));
    wrong=java;wrong.localAddress=0x0100000a;expect(!scanner::IsExactLoopbackPeer(2124,wrong,launcher));
    scanner::ScanSummary summary;
    for(const auto* name:{"Modrinth App.exe loopback connection","unknown.exe loopback connection","MSBuild.exe running","Unattributed PowerShell event"}) {
        scanner::RecordContextObservation(summary,name);scanner::RecordContextObservation(summary,name);
    }
    expect(summary.notes.size()==4);expect(summary.detections.empty());
    expect(summary.detectCount==0 && summary.suspiciousCount==0 && summary.warningCount==0);
    std::cout<<"PASS exact socket attribution; wrong port/address/state/PID rejected; contextual observations produce no findings and are deduplicated\n";
}
