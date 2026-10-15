#pragma once
#include "scanner/JvmBytecode.hpp"
#include "scanner/JvmCodeCapabilities.hpp"
#include <map>
namespace scanner {
struct JvmAssembledLiteral {size_t pc{},parts{};std::string text;};
struct JvmLiteralAssembly {std::vector<JvmAssembledLiteral> strings;size_t rejected{},limited{},workBytes{};};
// Recognize exact, contiguous literal-only builders. This is not a general JVM
// interpreter. Locals, fields, branches entering a chain and unknown calls stop
// reconstruction; unrelated constants are never concatenated by pool order.
inline JvmLiteralAssembly AssembleJvmLiteralStrings(std::span<const unsigned char> body,const JvmDecodedCode& decoded,
    const std::map<uint32_t,std::string_view>& classes,const std::map<uint32_t,std::string_view>& strings,
    const std::map<uint32_t,JvmMethodReference>& methods,size_t byteBudget=4*1024*1024,bool nativeBase64Only=false){
    JvmLiteralAssembly out;if(!decoded.valid||!decoded.completeFlow)return out;
    for(const auto& step:decoded.steps)if(step.pc>=body.size()||!step.length||step.length>body.size()-step.pc||step.opcode!=body[step.pc])return out;
    auto operand=[&](const JvmCodeStep& s){return s.length>=3?uint32_t((uint32_t(body[s.pc+1])<<8)|body[s.pc+2]):s.length==2?uint32_t(body[s.pc+1]):0u;};
    auto method=[&](const JvmCodeStep& s,const std::string& owner,const char* name,const std::string& signature){
        if(s.length!=3)return false;auto it=methods.find(operand(s));return it!=methods.end()&&it->second.owner==owner&&it->second.name==name&&it->second.descriptor==signature;};
    auto literal=[&](const JvmCodeStep& s)->const std::string_view*{
        if(!((s.opcode==0x12&&s.length==2)||(s.opcode==0x13&&s.length==3)))return nullptr;
        auto found=strings.find(operand(s));return found==strings.end()?nullptr:&found->second;};
    const auto& steps=decoded.steps;size_t aggregate=0;
    for(size_t i=0;i<steps.size();++i){
        const auto& start=steps[i];if(!start.reachable||start.opcode!=0xbb||start.length!=3)continue;
        auto type=classes.find(operand(start));if(type==classes.end()||(type->second!="java/lang/StringBuilder"&&type->second!="java/lang/StringBuffer"))continue;
        const std::string owner(type->second);size_t cursor=i+1;
        auto available=[&](size_t at){return at<steps.size()&&steps[at].reachable&&!steps[at].branchEntry;};
        if(!available(cursor)||steps[cursor].opcode!=0x59||steps[cursor].length!=1)continue;++cursor;
        std::string text,prefix;size_t parts=0;bool complete=false;
        auto compatible=[&](std::string_view value){if(!nativeBase64Only)return true;for(char c:value){if(prefix.size()==2)break;if(c==' '||c=='\t'||c=='\r'||c=='\n')continue;if(c!="TV"[prefix.size()])return false;prefix+=c;}return true;};
        if(available(cursor)){if(const auto* value=literal(steps[cursor])){if(!compatible(*value))continue;if(value->size()>2*1024*1024||value->size()>byteBudget-out.workBytes){++out.limited;continue;}out.workBytes+=value->size();text=*value;parts=1;++cursor;}}
        if(!available(cursor)||steps[cursor].opcode!=0xb7||!method(steps[cursor],owner,"<init>",parts?"(Ljava/lang/String;)V":"()V"))continue;++cursor;
        while(available(cursor)){
            const auto& step=steps[cursor];
            if(step.opcode==0xb6&&method(step,owner,"toString","()Ljava/lang/String;")){complete=true;break;}
            const auto* value=literal(step);if(!value||!available(cursor+1)||steps[cursor+1].opcode!=0xb6||
                !method(steps[cursor+1],owner,"append","(Ljava/lang/String;)L"+owner+";"))break;
            if(!compatible(*value))break;
            if(parts>=256||value->size()>2*1024*1024-text.size()||value->size()>byteBudget-out.workBytes){++out.limited;break;}
            out.workBytes+=value->size();text+=*value;++parts;cursor+=2;
        }
        if(complete&&parts>=2){
            if(out.strings.size()>=32||text.size()>4*1024*1024-aggregate){++out.limited;break;}
            aggregate+=text.size();out.strings.push_back({start.pc,parts,std::move(text)});i=cursor;
        }else ++out.rejected;
    }return out;
}
}
