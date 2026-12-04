#pragma once
#include "scanner/JvmBytecode.hpp"
#include "scanner/JvmCodeCapabilities.hpp"
#include "scanner/JvmLiteralStrings.hpp"
#include "scanner/CombatCodePattern.hpp"
#include <functional>
#include <set>
#include <map>
#include <stdexcept>
namespace scanner::class_analysis {
using MethodReference=JvmMethodReference;
struct ClassInfo { std::vector<std::string> strings,names,literals; std::vector<MethodReference> methods;std::string internalName,superName;
    std::set<std::pair<std::string,std::string>> declaredMethods;
    std::map<std::pair<std::string,std::string>,uint16_t> methodFlags;size_t extent{};
    std::vector<JvmMethodCodeEvidence> code;std::vector<JvmAssembledLiteral> assembled;
    size_t codeUnavailable{},codeInspected{},literalLimited{};CombatClassCode combat; };
inline ClassInfo ParseClass(const std::string& bytes,size_t& codeBudget,size_t& literalBudget,size_t& builderCodeBudget,CombatBudget* combatBudget=nullptr) {
    size_t offset=0;
    auto read=[&](size_t n)->uint32_t {
        if(n>4||n>bytes.size()-offset)throw std::runtime_error("Truncated class");
        uint32_t v=0;while(n--)v=(v<<8)|static_cast<unsigned char>(bytes[offset++]);return v;
    };
    auto skip=[&](size_t n){if(n>bytes.size()-offset)throw std::runtime_error("Truncated class");offset+=n;};
    if(read(4)!=0xCAFEBABE)throw std::runtime_error("Invalid class magic");
    skip(4);auto count=read(2);std::vector<std::string> pool(count);ClassInfo info;size_t declarationBytes=0;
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
    std::map<uint32_t,MethodReference> methodConstants,classMethods,fieldConstants;bool codeCandidate=false,builderCandidate=false,combatCandidate=false;size_t methodReferenceBytes=0;
    for(size_t i=1;i<constants.size();++i){const auto& c=constants[i];if(c.tag==10||c.tag==11) {
        const auto& owner=entry(c.first,7);const auto& nt=entry(c.second,12);
        entry(owner.first,1);entry(nt.first,1);entry(nt.second,1);
        const auto referenceSize=pool[owner.first].size()+pool[nt.first].size()+pool[nt.second].size();
        if(pool[owner.first].size()>4096||pool[nt.first].size()>4096||pool[nt.second].size()>4096||referenceSize>8*1024*1024-methodReferenceBytes)
            throw std::runtime_error("Class method reference memory bound");
        methodReferenceBytes+=referenceSize;
        MethodReference reference{pool[owner.first],pool[nt.first],pool[nt.second]};
        combatCandidate|=CombatInvocationRole(reference)!=0;
        codeCandidate|=JvmInvocationRoles(reference)!=JvmNoRole;
        builderCandidate|=(reference.owner=="java/lang/StringBuilder"||reference.owner=="java/lang/StringBuffer")&&(reference.name=="append"||reference.name=="toString");
        info.methods.push_back(reference);if(c.tag==10)classMethods.emplace(uint32_t(i),reference);methodConstants.emplace(uint32_t(i),std::move(reference));
    }}
    if(combatBudget)for(size_t i=1;i<constants.size();++i)if(constants[i].tag==9){
        const auto& owner=entry(constants[i].first,7);const auto& nt=entry(constants[i].second,12);
        entry(owner.first,1);entry(nt.first,1);entry(nt.second,1);
        if(pool[owner.first].size()>4096||pool[nt.first].size()>4096||pool[nt.second].size()>4096)continue;
        const auto expanded=pool[owner.first].size()+pool[nt.first].size()+pool[nt.second].size();
        if(expanded>8*1024*1024-methodReferenceBytes)throw std::runtime_error("Field reference memory bound");methodReferenceBytes+=expanded;
        MethodReference ref{pool[owner.first],pool[nt.first],pool[nt.second]};if(CombatFieldRole(ref)||CombatFieldRole(ref,0xb5)){combatCandidate=true;fieldConstants.emplace(uint32_t(i),std::move(ref));}
    }
    info.combat.flags=uint16_t(read(2));const auto thisClass=read(2),superClass=read(2);
    if(thisClass<count&&constants[thisClass].tag==7&&constants[thisClass].first<count&&constants[constants[thisClass].first].tag==1)
        info.internalName=pool[constants[thisClass].first];
    if(superClass){const auto& type=entry(superClass,7);entry(type.first,1);info.superName=pool[type.first];}
    // ClassLoader.defineClass overloads are final. Resolve this exact direct
    // superclass relation rather than missing javac's self-owner references.
    if(info.superName=="java/lang/ClassLoader")for(auto& [index,ref]:methodConstants){
        if(ref.owner!=info.internalName||ref.name!="defineClass")continue;auto resolved=ref;resolved.owner="java/lang/ClassLoader";
        if(JvmInvocationRoles(resolved)&JvmDefine){ref=std::move(resolved);codeCandidate=true;}
    }
    info.combat.name=info.internalName;
    std::set<std::string> mixinTargets;std::map<std::pair<std::string,std::string>,std::string> invokers;
    size_t annotationWork=8192;bool combatAnnotationsValid=true,combatClassValid=true;
    skip(read(2)*2);
    auto attributes=[&](bool method,const std::string& methodName,const std::string& methodDescriptor=std::string{},uint16_t methodFlags=0){auto n=read(2);bool sawCode=false;
        while(n--){const auto attribute=read(2);const auto length=read(4);if(length>bytes.size()-offset)throw std::runtime_error("Truncated attribute");
            const auto end=offset+length;
            if(method&&(codeCandidate||builderCandidate||(combatBudget&&combatCandidate))&&attribute<pool.size()&&pool[attribute]=="Code"){
                if(sawCode){++info.codeUnavailable;info.code.clear();info.assembled.clear();combatClassValid=false;if(combatBudget)++combatBudget->limited;offset=end;continue;}sawCode=true;
                try{
                    if(length<12)throw std::runtime_error("Truncated Code attribute");read(2);read(2);const auto size=read(4);
                    auto& methodBudget=codeCandidate?codeBudget:(builderCandidate?builderCodeBudget:combatBudget->bytes);
                    if(!size||size>65535||size>end-offset||size>methodBudget)throw std::runtime_error("Code extent/budget");
                    if(codeCandidate||builderCandidate)methodBudget-=size;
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
                    if(combatBudget&&combatCandidate){try{
                        CombatMethodCode m;m.name=methodName;m.descriptor=methodDescriptor;m.flags=methodFlags;m.body.assign(reinterpret_cast<const char*>(body.data()),body.size());m.handlers=handlers;
                        size_t work=body.size()+methodName.size()+methodDescriptor.size();if(work>combatBudget->bytes)throw std::runtime_error("Combat storage bound");
                        for(const auto& step:decoded.steps)if(step.reachable){
                            if(step.opcode==0xb4||step.opcode==0xb5){const auto cp=(uint32_t(body[step.pc+1])<<8)|body[step.pc+2];auto found=fieldConstants.find(cp);
                                if(!cp||cp>=constants.size()||constants[cp].tag!=9)throw std::runtime_error("Invalid combat field reference");
                                if(found!=fieldConstants.end()){if(m.operations.size()>=combatBudget->events)throw std::runtime_error("Combat event bound");m.operations.push_back({step.pc,CombatFieldRole(found->second,step.opcode),{},step.opcode,9});}
                            }
                        }
                        for(const auto& call:decoded.calls)if(call.reachable&&call.opcode!=0xba){const auto found=methodConstants.find(call.constant);
                            if(found==methodConstants.end()||!CombatInvocationKind(found->second,call.opcode,constants[call.constant].tag))throw std::runtime_error("Combat invocation kind");
                            const auto& ref=found->second;const auto role=CombatInvocationRole(ref);
                            { // Retain typed call edges; archive-local targets are resolved later, without trusting package names.
                                const auto expansion=ref.owner.size()+ref.name.size()+ref.descriptor.size()+sizeof(CombatOperation);
                                if(expansion>combatBudget->bytes-work||m.operations.size()>=combatBudget->events)throw std::runtime_error("Combat expanded event bound");work+=expansion;m.operations.push_back({call.pc,role,ref,call.opcode,constants[call.constant].tag});}
                        }
                        if(!combatBudget->methods||info.combat.methods.size()>=128||work>combatBudget->bytes||decoded.instructions>combatBudget->instructions||m.operations.size()>combatBudget->events)throw std::runtime_error("Combat work limit");
                        combatBudget->bytes-=work;combatBudget->instructions-=decoded.instructions;combatBudget->events-=m.operations.size();--combatBudget->methods;info.combat.methods.push_back(std::move(m));
                    }catch(const std::exception&){++combatBudget->limited;}}
                    if((codeCandidate||builderCandidate)&&literalBudget){auto literals=AssembleJvmLiteralStrings(body,decoded,classConstants,stringConstants,classMethods,(std::min<size_t>)(literalBudget,4*1024*1024),true);
                        literalBudget-=(std::min)(literalBudget,literals.workBytes);info.literalLimited+=literals.limited;
                        for(auto& literal:literals.strings)info.assembled.push_back(std::move(literal));}
                    if(codeCandidate||builderCandidate)++info.codeInspected;if(!evidence.calls.empty())info.code.push_back(std::move(evidence));
                }catch(const std::exception&){if(codeCandidate||builderCandidate)++info.codeUnavailable;if(combatBudget&&combatCandidate)++combatBudget->limited;offset=end;}
            }else if(combatBudget&&attribute<pool.size()&&(pool[attribute]=="RuntimeVisibleAnnotations"||pool[attribute]=="RuntimeInvisibleAnnotations")){
                try{
                    auto bounded=[&](size_t n){if(!annotationWork||n>end-offset)throw std::runtime_error("Annotation work/extent");--annotationWork;return read(n);};
                    std::function<std::vector<std::string>(unsigned)> element;
                    std::function<void(unsigned)> nestedAnnotation;
                    nestedAnnotation=[&](unsigned depth){if(depth>16)throw std::runtime_error("Annotation depth");entry(bounded(2),1);auto pairs=bounded(2);while(pairs--){entry(bounded(2),1);element(depth+1);}};
                    element=[&](unsigned depth)->std::vector<std::string>{if(depth>16)throw std::runtime_error("Annotation depth");auto tag=bounded(1);std::vector<std::string> values;
                        if(tag=='s'||tag=='c'){auto cp=bounded(2);entry(cp,1);if(pool[cp].size()>4096)throw std::runtime_error("Annotation value length");values.push_back(std::string(1,char(tag))+pool[cp]);}
                        else if(tag=='['){auto count=bounded(2);while(count--){auto part=element(depth+1);values.insert(values.end(),part.begin(),part.end());if(values.size()>128)throw std::runtime_error("Annotation array limit");}}
                        else if(tag=='@')nestedAnnotation(depth+1);
                        else if(tag=='e'){entry(bounded(2),1);entry(bounded(2),1);}
                        else if(std::string_view("BCDFIJSZ").find(char(tag))!=std::string_view::npos)bounded(2);
                        else throw std::runtime_error("Annotation element tag");return values;
                    };
                    auto count=bounded(2);while(count--){auto type=bounded(2);entry(type,1);const bool mixin=!method&&methodName.empty()&&pool[type]=="Lorg/spongepowered/asm/mixin/Mixin;";
                        const bool invoker=method&&pool[type]=="Lorg/spongepowered/asm/mixin/gen/Invoker;";
                        auto pairs=bounded(2);std::string target;bool valid=true;
                        while(pairs--){auto key=bounded(2);entry(key,1);auto values=element(0);
                            if(mixin&&pool[key]=="value")for(const auto& value:values)if(value.starts_with("cL")&&value.ends_with(';'))mixinTargets.insert(value.substr(2,value.size()-3));
                            if(invoker&&pool[key]=="value"){if(values.size()!=1||!values[0].starts_with('s'))valid=false;else target=values[0].substr(1);}
                        }
                        if(invoker&&valid&&(methodFlags&0x400)&&invokers.size()<128)invokers.emplace(std::make_pair(methodName,methodDescriptor),target);
                    }
                    if(offset!=end)throw std::runtime_error("Annotation trailing bytes");
                }catch(const std::exception&){++combatBudget->limited;combatAnnotationsValid=false;invokers.clear();mixinTargets.clear();}
                offset=end;
            }else skip(length);
        }};
    for(int section=0;section<2;++section) {
        auto n=read(2);while(n--) {
            auto flags=read(2),name=read(2),descriptor=read(2);
            if(name>=pool.size())throw std::runtime_error("Invalid member name");
            entry(name,1);entry(descriptor,1);
            // Member tables can reuse long UTF8 constants thousands of times.
            // Bound expanded metadata, not only the small input class file.
            const auto declarationSize=pool[name].size()+pool[descriptor].size();
            if(pool[name].size()>4096||pool[descriptor].size()>4096||declarationSize>4*1024*1024-declarationBytes)
                throw std::runtime_error("Class member declaration memory bound");
            declarationBytes+=declarationSize;
            if(section==1){const auto identity=std::make_pair(pool[name],pool[descriptor]);
                if(!info.declaredMethods.insert(identity).second)throw std::runtime_error("Duplicate class method signature");
                info.methodFlags.emplace(identity,uint16_t(flags));}
            if(!(flags&0x1000) && !pool[name].empty() && pool[name][0]!='<')info.names.push_back(pool[name]);
            attributes(section==1,pool[name],pool[descriptor],uint16_t(flags));
        }
    }
    attributes(false,{});
    if(!combatClassValid)info.combat.methods.clear();
    if(combatBudget&&combatClassValid&&combatAnnotationsValid&&(info.combat.flags&0x200)&&mixinTargets.size()==1&&CombatClient(*mixinTargets.begin()))for(const auto& [method,target]:invokers){
        auto inferred=target;if(inferred.empty()){
            const auto prefix=method.first.starts_with("invoke")?6u:(method.first.starts_with("call")?4u:0u);
            if(!prefix||method.first.size()==prefix)continue;inferred=method.first.substr(prefix);if(inferred[0]>='A'&&inferred[0]<='Z')inferred[0]+=32;
        }
        if(auto role=CombatInvocationRole({*mixinTargets.begin(),inferred,method.second})){
            const auto expansion=info.internalName.size()+method.first.size()+method.second.size()+sizeof(CombatAlias);
            if(expansion>combatBudget->bytes){++combatBudget->limited;continue;}combatBudget->bytes-=expansion;
            info.combat.aliases.push_back({{info.internalName,method.first,method.second},role});
        }
    }
    info.extent=offset;
    return info;
}

}
