#include "scanner/ScriptBlockFragments.hpp"
#include "scanner/FilelessChecks.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{
    using namespace scanner;unsigned checks=0;auto expect=[&](bool ok,const char* name){++checks;if(!ok)throw std::runtime_error(name);};
    auto part=[](uint32_t number,std::string text){return ScriptBlockFragment{"Microsoft-Windows-PowerShell/Operational","owned-fixture","12345678-1234-5678-9012-123456789abc",std::move(text),100,number,2,10000000,number};};
    ScriptBlockFragments good;
    auto one=part(1,"VirtualAlloc Marshal "),two=part(2,"GetDelegateForFunctionPointer");
    expect(FilelessIndicator(one.text).empty()&&FilelessIndicator(two.text).empty(),"old per-event review misses separated capabilities");
    good.Add(two);good.Add(one);good.Add(one);
    auto completed=good.Complete();expect(completed.size()==1,"reverse event order and exact duplicate handled");
    expect(!FilelessIndicator(completed[0].text).empty(),"full reassembled native-loader capability visible");
    expect(completed[0].parts==2&&completed[0].firstRecord==1&&completed[0].lastRecord==2,"source record range preserved");
    {ScriptBlockFragments missing;missing.Add(one);expect(missing.Complete().empty()&&missing.Incomplete()==1,"missing fragment never fabricated");}
    for(int condition=0;condition<6;++condition){
        ScriptBlockFragments separate;auto altered=two;
        if(condition==0)altered.pid=101;if(condition==1)altered.computer="other";if(condition==2)altered.channel="PowerShellCore/Operational";
        if(condition==3)altered.id="22345678-1234-5678-9012-123456789abc";if(condition==4)altered.time+=6ull*60*10000000;if(condition==5)altered.total=3;
        separate.Add(one);separate.Add(altered);expect(separate.Complete().empty(),"unrelated hosts/processes/blocks/channels/time/totals never joined");
    }
    {ScriptBlockFragments conflict;conflict.Add(one);conflict.Add(two);auto changed=two;changed.text="other";conflict.Add(changed);expect(conflict.Complete().empty(),"late conflicting duplicate invalidates completed candidate");}
    {ScriptBlockFragments malformed;auto f=one;f.id="invalid";malformed.Add(f);f=one;f.number=0;malformed.Add(f);f=one;f.total=257;malformed.Add(f);expect(malformed.Complete().empty()&&malformed.rejected==3,"bad indices identities and totals rejected");}
    {ScriptBlockFragments huge;auto f=one;f.text=std::string(2*1024*1024,'x');huge.Add(f);huge.Add(two);expect(huge.Complete().empty()&&huge.limited==1,"per-block byte limit visible");}
    {ScriptBlockFragments benign;benign.Add(part(1,"Write-Output "));benign.Add(part(2,"'hello'"));expect(FilelessIndicator(benign.Complete()[0].text).empty(),"benign script stays clean");}
    std::cout<<"PASS "<<checks<<" bounded script-block correlation checks; fixture text never executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
