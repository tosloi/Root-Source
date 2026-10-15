#include "scanner/PePngResources.hpp"
#include "embedded_payload_fixtures.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{
    using namespace scanner;using namespace payload_fixture;unsigned checks=0;std::atomic<bool> cancel=false;
    auto expect=[&](bool ok,const char* message){++checks;if(!ok)throw std::runtime_error(message);};
    const auto cases=Cases();
    for(const auto& [name,png]:cases){
        auto exe=HostResource(png);expect(bool(ValidateEmbeddedPe(exe)),"outer file has bounded native sections");
        const auto result=InspectPePngResources(exe,cancel);
        expect(result.native&&result.complete&&result.leaves==1&&result.images==1,"resource tree leaf inspected completely");
        expect(result.findings.size()==1&&result.findings[0].resourceOffset==1152,"PNG payload recovered at exact resource extent");
        expect(result.findings[0].payload.dll&&result.findings[0].resourceSize==png.size(),"embedded native payload matches resource bounds");
        std::cout<<"RESOURCE "<<name<<" | "<<result.findings[0].payload.route<<'\n';
    }
    expect(InspectPePngResources(HostResource(Png()),cancel).findings.empty(),"ordinary PNG resource stays clean");
    expect(InspectPePngResources(Native(),cancel).findings.empty(),"ordinary native file stays clean");
    {auto host=HostResource(cases[0].second);Le(host,1044,0x80000000);auto r=InspectPePngResources(host,cancel);expect(!r.complete&&r.findings.empty(),"resource directory cycle rejected");}
    {auto host=HostResource(cases[0].second);Le(host,1120,0xfffffff0);auto r=InspectPePngResources(host,cancel);expect(!r.complete&&r.findings.empty(),"resource RVA overflow rejected");}
    {auto host=HostResource(cases[0].second);Le(host,1124,0xffffffff);auto r=InspectPePngResources(host,cancel);expect(!r.complete&&r.findings.empty(),"resource extent overflow rejected");}
    {auto host=HostResource(cases[0].second);Le(host,1044,0x8000ffff);auto r=InspectPePngResources(host,cancel);expect(!r.complete&&r.findings.empty(),"resource directory offset bounded");}
    {auto host=HostResource(Png());host+=cases[0].second;auto r=InspectPePngResources(host,cancel);expect(r.findings.empty(),"unrelated bytes beyond leaf not assigned to a PNG resource");}
    {cancel=true;auto r=InspectPePngResources(HostResource(cases[0].second),cancel);expect(!r.complete&&r.findings.empty(),"resource cancellation honored");cancel=false;}
    std::cout<<"PASS "<<checks<<" native resource/PNG checks; no executable loaded\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
