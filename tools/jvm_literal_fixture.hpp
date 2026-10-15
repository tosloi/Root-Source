#pragma once
#include <string>
#include <vector>
#include <cstdint>
namespace literal_fixture {
inline void U2(std::string& b,uint32_t n){b+=char(n>>8);b+=char(n);}
inline void U4(std::string& b,uint32_t n){for(int i=3;i>=0;--i)b+=char(n>>(i*8));}
struct Pool {
    std::vector<std::string> items;
    uint16_t Utf(const std::string& value){std::string b(1,1);U2(b,static_cast<uint32_t>(value.size()));b+=value;items.push_back(b);return static_cast<uint16_t>(items.size());}
    uint16_t Entry(unsigned tag,uint16_t first,uint16_t second=0){std::string b(1,char(tag));U2(b,first);if(tag==10||tag==12)U2(b,second);items.push_back(b);return static_cast<uint16_t>(items.size());}
    uint16_t Class(const std::string& name){return Entry(7,Utf(name));}
    uint16_t String(const std::string& text){return Entry(8,Utf(text));}
    uint16_t Method(const std::string& owner,const std::string& name,const std::string& signature){auto cls=Class(owner),method=Utf(name),type=Utf(signature);auto nt=Entry(12,method,type);return Entry(10,cls,nt);}
};
inline std::string Builder(const std::string& a,const std::string& b,const std::string& className="fixture/HiddenBuilderPayload"){
    Pool p;auto own=p.Class(className),object=p.Class("java/lang/Object"),builder=p.Class("java/lang/StringBuilder");
    auto init=p.Method("java/lang/StringBuilder","<init>","()V"),append=p.Method("java/lang/StringBuilder","append","(Ljava/lang/String;)Ljava/lang/StringBuilder;"),finish=p.Method("java/lang/StringBuilder","toString","()Ljava/lang/String;");
    auto first=p.String(a),second=p.String(b),method=p.Utf("payload"),signature=p.Utf("()Ljava/lang/String;"),codeName=p.Utf("Code");
    std::string body;auto instruction=[&](unsigned op,uint16_t index){body+=char(op);U2(body,index);};
    instruction(0xbb,builder);body+=char(0x59);instruction(0xb7,init);instruction(0x13,first);instruction(0xb6,append);instruction(0x13,second);instruction(0xb6,append);instruction(0xb6,finish);body+=char(0xb0);
    std::string code;U2(code,2);U2(code,0);U4(code,static_cast<uint32_t>(body.size()));code+=body;U2(code,0);U2(code,0);
    std::string out("\xca\xfe\xba\xbe",4);U2(out,0);U2(out,52);U2(out,static_cast<uint32_t>(p.items.size()+1));for(const auto& item:p.items)out+=item;
    U2(out,0x21);U2(out,own);U2(out,object);U2(out,0);U2(out,0);U2(out,1);U2(out,9);U2(out,method);U2(out,signature);U2(out,1);U2(out,codeName);U4(out,static_cast<uint32_t>(code.size()));out+=code;U2(out,0);return out;
}
inline std::string Literals(const std::vector<std::string>& values,const std::string& className,unsigned duplicateFirst=0){
    Pool p;auto own=p.Class(className),object=p.Class("java/lang/Object");
    for(size_t i=0;i<values.size();++i){auto literal=p.Utf(values[i]);p.Entry(8,literal);if(i==0)for(unsigned n=0;n<duplicateFirst;++n)p.Entry(8,literal);}
    std::string out("\xca\xfe\xba\xbe",4);U2(out,0);U2(out,52);U2(out,static_cast<uint32_t>(p.items.size()+1));for(const auto& item:p.items)out+=item;
    U2(out,0x21);U2(out,own);U2(out,object);U2(out,0);U2(out,0);U2(out,0);U2(out,0);return out;
}
}
