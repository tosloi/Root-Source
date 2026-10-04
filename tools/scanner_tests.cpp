#include "scanner/SignatureMatcher.hpp"
#include "scanner/UserSignatures.hpp"
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
void require(bool good) { if(!good)throw std::runtime_error("Matcher regression failed"); }
int main() {
    scanner::SignatureMatcher matcher;
    matcher.AddAsciiAndUtf16("AimAssist",0);
    matcher.AddAsciiAndUtf16("AutoCrystal",1);
    matcher.AddAsciiAndUtf16("Ａｕｔｏ",2);
    matcher.AddAsciiAndUtf16("じ.class",3);
    matcher.Build();
    for(auto text:std::vector<std::string>{"___aIMaSSIST__AutoCrystal___","Ａｕｔｏ--じ.class"}) {
        std::vector<std::pair<int,size_t>> expected;
        matcher.Search(text,0,[&](int id,size_t at){expected.emplace_back(id,at);});
        require(expected.size()==2);
        for(size_t split=1;split<text.size();++split) {
            std::vector<std::pair<int,size_t>> actual;
            auto first=text.substr(0,split);
            matcher.Search(first,0,[&](int id,size_t at){actual.emplace_back(id,at);});
            auto tail=first.substr(first.size()-std::min(first.size(),matcher.maxLength-1));
            matcher.Search(tail+text.substr(split),tail.size(),[&](int id,size_t at){actual.emplace_back(id,split-tail.size()+at);});
            require(actual==expected);
        }
    }
    std::string wide;for(char c:std::string("AutoCrystal")){wide+=c;wide+='\0';}
    int hits=0;matcher.Search(wide,0,[&](int id,size_t at){require(id==1&&at==0);++hits;});require(hits==1);
    const char japanese[]={char(0x58),char(0x30),'.',0,'c',0,'l',0,'a',0,'s',0,'s',0};
    hits=0;matcher.Search(std::string(japanese,sizeof(japanese)),0,[&](int id,size_t at){require(id==3&&at==0);++hits;});require(hits==1);
    hits=0;matcher.Search("ordinary.client.mixins.json",0,[&](int,size_t){++hits;});require(hits==0);
    scanner::SignatureMatcher supplied;
    for(size_t i=0;i<scanner::UserSignatures.size();++i)supplied.AddAsciiAndUtf16(scanner::UserSignatures[i],static_cast<int>(i));
    supplied.Build();
    for(size_t i=0;i<scanner::UserSignatures.size();++i) {
        bool found=false; supplied.Search(scanner::UserSignatures[i],0,[&](int id,size_t at){if(id==i && at==0)found=true;});require(found);
    }
    std::cout<<"PASS: all "<<scanner::UserSignatures.size()<<" user rules; ASCII case, Unicode, UTF-16, split boundaries, exact offsets, deduplication and benign mixin fixture.\n";
}
