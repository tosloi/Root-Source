#pragma once
#include "scanner/JvmBytecode.hpp"
#include "scanner/JvmCodeCapabilities.hpp"
#include "scanner/JvmLiteralStrings.hpp"
#include <set>
#include <map>
#include <stdexcept>
namespace scanner::class_analysis {
using MethodReference=JvmMethodReference;
struct ClassInfo { std::vector<std::string> strings,names,literals; std::vector<MethodReference> methods;std::string internalName,superName;
    std::set<std::pair<std::string,std::string>> declaredMethods;size_t extent{};
    std::vector<JvmMethodCodeEvidence> code;std::vector<JvmAssembledLiteral> assembled;
    size_t codeUnavailable{},codeInspected{},literalLimited{}; };
inline ClassInfo ParseClass(const std::string& bytes,size_t& codeBudget,size_t& literalBudget,size_t& builderCodeBudget) {
    size_t offset=0;
    auto read=[&](size_t n)->uint32_t {
        if(n>4||n>bytes.size()-offset)throw std::runtime_error("Truncated class");
        uint32_t v=0;while(n--)v=(v<<8)|static_cast<unsigned char>(bytes[offset++]);return v;
    };
    auto skip=[&](size_t n){if(n>bytes.size()-offset)throw std::runtime_error("Truncated class");offset+=n;};
    if(read(4)!=0xCAFEBABE)throw std::runtime_error("Invalid class magic");
    skip(4);auto count=read(2);std::vector<std::string> pool(count);ClassInfo info;
    struct Constant { uint32_t tag{},first{},second{}; };
    std::vector<Constant> constants(count);
    for(uint32_t i=1;i<count;++i) {
        auto tag=read(1);
        constants[i].tag=tag;
        switch(tag) {
            case 1: {auto n=read(2);if(n>bytes.size()-offset)throw std::runtime_error("Invalid UTF8 length");pool[i]=bytes.substr(offset,n);info.strings.push_back(pool[i]);skip(n);break;}
            case 9:case 10:case 11:case 12:constants[i].first=read(2);constants[i].second=read(2);break;
            case 3:case 4:case 17:case 18:skip(4);break;
            case 5:case 6:skip(8);++i;break;
            case 7:constants[i].first=read(2);break;
            case 8:constants[i].first=read(2);break;
            case 16:case 19:case 20:skip(2);break;
            case 15:skip(3);break;
            default:throw std::runtime_error("Unsupported class constant");
        }
    }
    auto entry=[&](uint32_t index,uint32_t tag)->const Constant& {
        if(!index||index>=count||constants[index].tag!=tag)throw std::runtime_error("Invalid method reference");
        return constants[index];
    };
    std::set<uint32_t> literalIndices;std::map<uint32_t,std::string_view> classConstants,stringConstants;
    for(size_t i=1;i<constants.size();++i){const auto& constant=constants[i];
        if(constant.tag==8){entry(constant.first,1);stringConstants[uint32_t(i)]=pool[constant.first];if(literalIndices.insert(constant.first).second)info.literals.push_back(pool[constant.first]);}
        if(constant.tag==7){entry(constant.first,1);classConstants[uint32_t(i)]=pool[constant.first];}}
    std::map<uint32_t,MethodReference> methodConstants,classMethods;bool codeCandidate=false,builderCandidate=false;size_t methodReferenceBytes=0;
    for(size_t i=1;i<constants.size();++i){const auto& c=constants[i];if(c.tag==10||c.tag==11) {
        const auto& owner=entry(c.first,7);const auto& nt=entry(c.second,12);
        entry(owner.first,1);entry(nt.first,1);entry(nt.second,1);
        const auto referenceSize=pool[owner.first].size()+pool[nt.first].size()+pool[nt.second].size();
        if(pool[owner.first].size()>4096||pool[nt.first].size()>4096||pool[nt.second].size()>4096||referenceSize>8*1024*1024-methodReferenceBytes)
            throw std::runtime_error("Class method reference memory bound");
        methodReferenceBytes+=referenceSize;
        MethodReference reference{pool[owner.first],pool[nt.first],pool[nt.second]};
        codeCandidate|=JvmInvocationRoles(reference)!=JvmNoRole;
        builderCandidate|=(reference.owner=="java/lang/StringBuilder"||reference.owner=="java/lang/StringBuffer")&&(reference.name=="append"||reference.name=="toString");
        info.methods.push_back(reference);if(c.tag==10)classMethods.emplace(uint32_t(i),reference);methodConstants.emplace(uint32_t(i),std::move(reference));
    }}
    read(2);const auto thisClass=read(2),superClass=read(2);
    if(thisClass<count&&constants[thisClass].tag==7&&constants[thisClass].first<count&&constants[constants[thisClass].first].tag==1)
        info.internalName=pool[constants[thisClass].first];
    if(superClass){const auto& type=entry(superClass,7);entry(type.first,1);info.superName=pool[type.first];}
    // ClassLoader.defineClass overloads are final. Resolve this exact direct
    // superclass relation rather than missing javac's self-owner references.
    if(info.superName=="java/lang/ClassLoader")for(auto& [index,ref]:methodConstants){
        if(ref.owner!=info.internalName||ref.name!="defineClass")continue;auto resolved=ref;resolved.owner="java/lang/ClassLoader";
        if(JvmInvocationRoles(resolved)&JvmDefine){ref=std::move(resolved);codeCandidate=true;}
    }
    skip(read(2)*2);
    auto attributes=[&](bool method,const std::string& methodName){auto n=read(2);bool sawCode=false;
        while(n--){const auto attribute=read(2);const auto length=read(4);if(length>bytes.size()-offset)throw std::runtime_error("Truncated attribute");
            const auto end=offset+length;
            if(method&&(codeCandidate||builderCandidate)&&attribute<pool.size()&&pool[attribute]=="Code"){
                if(sawCode){++info.codeUnavailable;info.code.clear();info.assembled.clear();offset=end;continue;}sawCode=true;
                try{
                    if(length<12)throw std::runtime_error("Truncated Code attribute");read(2);read(2);const auto size=read(4);
                    auto& methodBudget=codeCandidate?codeBudget:builderCodeBudget;
                    if(!size||size>65535||size>end-offset||size>methodBudget)throw std::runtime_error("Code extent/budget");
                    methodBudget-=size;
                    auto body=std::span(reinterpret_cast<const unsigned char*>(bytes.data()+offset),size);skip(size);
                    if(end-offset<2)throw std::runtime_error("Missing exception table");const auto entries=read(2);
                    if(entries>128||size_t(entries)*8>end-offset)throw std::runtime_error("Exception table bound");
                    std::vector<JvmCodeHandler> handlers;
                    for(uint32_t i=0;i<entries;++i){const auto start=read(2),finish=read(2),handler=read(2),catchType=read(2);if(catchType)entry(catchType,7);handlers.push_back({start,finish,handler});}
                    if(end-offset<2)throw std::runtime_error("Missing Code attributes");auto nested=read(2);
                    while(nested--){if(end-offset<6)throw std::runtime_error("Truncated Code subattribute");read(2);const auto nestedLength=read(4);if(nestedLength>end-offset)throw std::runtime_error("Code subattribute bound");skip(nestedLength);}
                    if(offset!=end)throw std::runtime_error("Unexpected Code trailing data");
                    const auto decoded=DecodeJvmCode(body,handlers);if(!decoded.valid||!decoded.completeFlow)throw std::runtime_error("Instruction/control-flow coverage incomplete");
                    JvmMethodCodeEvidence evidence;evidence.method=methodName.size()<=256?methodName:"[oversized method name omitted]";std::set<uint32_t> seen;
                    for(const auto& call:decoded.calls){
                        if(!call.reachable||call.opcode==0xba)continue;
                        auto found=methodConstants.find(call.constant);if(found==methodConstants.end())throw std::runtime_error("Invalid invocation reference");
                        const auto tag=constants[call.constant].tag;
                        if((call.opcode==0xb9&&tag!=11)||(call.opcode==0xb6&&tag!=10))throw std::runtime_error("Invocation constant tag mismatch");
                        if(!JvmKnownApiInvocationKind(found->second,call.opcode,tag))throw std::runtime_error("Known API invocation kind mismatch");
                        if(JvmInvocationRoles(found->second)!=JvmNoRole&&seen.insert(call.constant).second)evidence.calls.push_back(found->second);
                    }
                    if(literalBudget){auto literals=AssembleJvmLiteralStrings(body,decoded,classConstants,stringConstants,classMethods,(std::min<size_t>)(literalBudget,4*1024*1024),true);
                        literalBudget-=(std::min)(literalBudget,literals.workBytes);info.literalLimited+=literals.limited;
                        for(auto& literal:literals.strings)info.assembled.push_back(std::move(literal));}
                    ++info.codeInspected;if(!evidence.calls.empty())info.code.push_back(std::move(evidence));
                }catch(const std::exception&){++info.codeUnavailable;offset=end;}
            }else skip(length);
        }};
    for(int section=0;section<2;++section) {
        auto n=read(2);while(n--) {
            auto flags=read(2),name=read(2),descriptor=read(2);
            if(name>=pool.size())throw std::runtime_error("Invalid member name");
            entry(name,1);entry(descriptor,1);if(section==1)info.declaredMethods.emplace(pool[name],pool[descriptor]);
            if(!(flags&0x1000) && !pool[name].empty() && pool[name][0]!='<')info.names.push_back(pool[name]);
            attributes(section==1,pool[name]);
        }
    }
    attributes(false,{});
    info.extent=offset;
    return info;
}

}
