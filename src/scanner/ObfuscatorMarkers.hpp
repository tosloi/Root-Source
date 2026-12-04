#pragma once
#include <utility>
#include <string>
#include <vector>
namespace scanner {
inline bool MatchesObfuscatorMarker(const std::string& text,const std::string& marker){
    if(marker.empty())return false;
    auto identifier=[](unsigned char c){return (c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='$';};
    for(size_t at=text.find(marker);at!=std::string::npos;at=text.find(marker,at+1)){
        const size_t end=at+marker.size();
        if((at==0||!identifier(text[at-1]))&&
           (end==text.size()||!identifier(marker.back())||!identifier(text[end])))return true;
    }
    return false;
}
inline const std::vector<std::pair<std::string,std::string>> ObfuscatorMarkers = {
{"allatori","Allatori"},
{"me/lpk/","SkidFuscator (LPK)"},
{"zenix/skid","Zenix SkidFuscator"},
{"radon/","Radon"},
{"bozar","Bozar"},
{"branchlock","Branchlock"},
{"com/preemptive","DashO"},
{"superblaubeere27","Superblaubeere27"},
{"stringer","Stringer"},
{"javaguard","JavaGuard"},
{"de/xbrowniecodez","Branchlock/XBrownie"},
{"com/yworks/yguard","yGuard"},
{"dev/skidfuscator","Skidfuscator"},
{"skidfuscator.dev","Skidfuscator"},
{"paramorphism","Paramorphism"},
{"paramorphism-","Paramorphism"},
{"itzsomebody/radon","Radon"},
{"sim0n/caesium","Caesium"},
{"vimasig/bozar","Bozar"},
{"branchlock.dev","Branchlock"},
{"com/binscure","Binscure"},
{"superblaubeere","SuperBlaubeere"},
{"qprotect","QProtect"},
{"mdma.dev/qprotect","QProtect"},
{"zkmflow","Zelix KlassMaster"},
{"zelixklassmaster","Zelix KlassMaster"},
{"com/zelix","Zelix KlassMaster"},
{"stringerjavaobfuscator","Stringer"},
{"com/licel/stringer","Stringer"},
{"jnic.obf","JNIC"},
{"jnic-obfuscator","JNIC"},
{"scutiobf","Scuti"},
{"scuti.obf","Scuti"},
{"smokeobf","Smoke"},
{"smoke.obf","Smoke"}
}; }
