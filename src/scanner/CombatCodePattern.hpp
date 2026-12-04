#pragma once
#include "scanner/JvmBytecode.hpp"
#include "scanner/JvmCodeCapabilities.hpp"
#include <array>
#include <map>
#include <set>
#include <tuple>
#include <string_view>
namespace scanner {
enum CombatCodeRole : uint16_t {CombatCrosshair=1,CombatEntityHit=2,CombatCooldown=4,CombatAttack=8,
    CombatSelection=16,CombatAngle=32,CombatYaw=64,CombatPitch=128,CombatBranch=256,CombatClock=512};
inline bool CombatClient(std::string_view owner){return owner=="net/minecraft/class_310"||owner=="net/minecraft/client/MinecraftClient"||owner=="net/minecraft/client/Minecraft";}
inline bool CombatEntityOwner(std::string_view o){return o=="net/minecraft/class_746"||o=="net/minecraft/class_1657"||o=="net/minecraft/class_1297"||o=="net/minecraft/client/network/ClientPlayerEntity"||o=="net/minecraft/entity/player/PlayerEntity"||o=="net/minecraft/entity/Entity"||o=="net/minecraft/client/player/LocalPlayer"||o=="net/minecraft/world/entity/player/Player"||o=="net/minecraft/world/entity/Entity";}
inline bool CombatWorldOwner(std::string_view o){return o=="net/minecraft/class_638"||o=="net/minecraft/class_1937"||o=="net/minecraft/class_1924"||o=="net/minecraft/client/world/ClientWorld"||o=="net/minecraft/world/World"||o=="net/minecraft/world/EntityView";}
inline bool CombatAngleOwner(std::string_view o){return o=="java/lang/Math"||o=="java/lang/StrictMath"||o=="net/minecraft/class_3532"||o=="net/minecraft/util/math/MathHelper";}
inline uint16_t CombatInvocationRole(const JvmMethodReference& r){
    const auto& o=r.owner;const auto& n=r.name;const auto& d=r.descriptor;
    if(o=="java/lang/System"&&(n=="nanoTime"||n=="currentTimeMillis")&&d=="()J")return CombatClock;
    if(CombatAngleOwner(o)&&(n=="atan2"||(o=="net/minecraft/class_3532"&&n=="method_15349"))&&d=="(DD)D")return CombatAngle;
    if(CombatClient(o)&&((n=="method_1536"||n=="doAttack"||n=="startAttack")&&d=="()Z"))return CombatAttack;
    const bool player=CombatEntityOwner(o);
    if(player&&d=="(F)F"&&(n=="method_7261"||n=="getAttackCooldownProgress"||n=="getAttackStrengthScale"))return CombatCooldown;
    if(player&&d=="(F)V"){
        if(n=="method_36456"||n=="setYaw"||n=="setYRot")return CombatYaw;
        if(n=="method_36457"||n=="setPitch"||n=="setXRot")return CombatPitch;
    }
    if(player&&((d=="(FF)V"&&(n=="method_5710"||n=="setRotation"))||(d=="(DD)V"&&(n=="method_5872"||n=="changeLookDirection"))))return CombatYaw|CombatPitch;
    if(CombatWorldOwner(o)){
        if((n=="method_18456"||n=="getPlayers")&&d=="()Ljava/util/List;")return CombatSelection;
        if(n=="method_8390"&&d=="(Ljava/lang/Class;Lnet/minecraft/class_238;Ljava/util/function/Predicate;)Ljava/util/List;")return CombatSelection;
        if(n=="getEntitiesByClass"&&d=="(Ljava/lang/Class;Lnet/minecraft/util/math/Box;Ljava/util/function/Predicate;)Ljava/util/List;")return CombatSelection;
        if(n=="method_8335"&&d=="(Lnet/minecraft/class_1297;Lnet/minecraft/class_238;)Ljava/util/List;")return CombatSelection;
        if(n=="getOtherEntities"&&(d=="(Lnet/minecraft/entity/Entity;Lnet/minecraft/util/math/Box;)Ljava/util/List;"||d=="(Lnet/minecraft/entity/Entity;Lnet/minecraft/util/math/Box;Ljava/util/function/Predicate;)Ljava/util/List;"))return CombatSelection;
    }
    if((o=="net/minecraft/class_638"||o=="net/minecraft/class_1937"||o=="net/minecraft/class_1924")&&n=="method_8333"&&
       d=="(Lnet/minecraft/class_1297;Lnet/minecraft/class_238;Ljava/util/function/Predicate;)Ljava/util/List;")return CombatSelection;
    if((o=="net/minecraft/class_638"&&n=="method_18112"&&d=="()Ljava/lang/Iterable;")||
       (o=="net/minecraft/client/world/ClientWorld"&&n=="getEntities"&&d=="()Ljava/lang/Iterable;")||
       (o=="net/minecraft/client/multiplayer/ClientLevel"&&n=="entitiesForRendering"&&d=="()Ljava/lang/Iterable;"))return CombatSelection;
    if((o=="net/minecraft/class_3966"&&n=="method_17782"&&d=="()Lnet/minecraft/class_1297;")||
       (o=="net/minecraft/util/hit/EntityHitResult"&&n=="getEntity"&&d=="()Lnet/minecraft/entity/Entity;")||
       (o=="net/minecraft/world/phys/EntityHitResult"&&n=="getEntity"&&d=="()Lnet/minecraft/world/entity/Entity;"))return CombatEntityHit;
    if((o=="net/minecraft/class_636"&&n=="method_2918"&&d=="(Lnet/minecraft/class_1657;Lnet/minecraft/class_1297;)V")||
       (o=="net/minecraft/client/network/ClientPlayerInteractionManager"&&n=="attackEntity"&&d=="(Lnet/minecraft/entity/player/PlayerEntity;Lnet/minecraft/entity/Entity;)V")||
       (o=="net/minecraft/client/multiplayer/MultiPlayerGameMode"&&n=="attack"&&d=="(Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/entity/Entity;)V"))return CombatAttack;
    return 0;
}
inline uint16_t CombatFieldRole(const JvmMethodReference& r,uint8_t opcode=0xb4){
    if(opcode==0xb5&&CombatEntityOwner(r.owner)&&r.descriptor=="F"){
        if(r.name=="field_6031"||r.name=="yaw")return CombatYaw;
        if(r.name=="field_5965"||r.name=="pitch")return CombatPitch;
    }
    if(opcode!=0xb4)return 0;
    if(!CombatClient(r.owner))return 0;
    if((r.name=="field_1765"&&r.descriptor=="Lnet/minecraft/class_239;")||
       (r.name=="crosshairTarget"&&r.descriptor=="Lnet/minecraft/util/hit/HitResult;")||
       (r.name=="hitResult"&&r.descriptor=="Lnet/minecraft/world/phys/HitResult;"))return CombatCrosshair;
    return 0;
}
inline bool CombatInvocationKind(const JvmMethodReference& call,uint8_t opcode,uint32_t tag){
    if(!CombatInvocationRole(call))return true;
    return tag==10&&((CombatAngleOwner(call.owner)||call.owner=="java/lang/System")?opcode==0xb8:(opcode==0xb6||opcode==0xb7));
}
struct CombatBudget {size_t bytes{8*1024*1024},instructions{200000},events{16384},methods{2048},states{200000},edges{400000},limited{};};
struct CombatOperation {size_t pc{};uint16_t roles{};JvmMethodReference call;uint8_t opcode{};uint32_t tag{};};
struct CombatMethodCode {std::string name,descriptor,body;uint16_t flags{};std::vector<JvmCodeHandler> handlers;std::vector<CombatOperation> operations;};
struct CombatAlias {JvmMethodReference from;uint16_t role{};};
struct CombatClassCode {std::string name;uint16_t flags{};std::vector<CombatMethodCode> methods;std::vector<CombatAlias> aliases;};
using CombatMethodKey=std::tuple<std::string,std::string,std::string>;
inline CombatMethodKey CombatKey(const JvmMethodReference& r){return {r.owner,r.name,r.descriptor};}
struct CombatCodeResult {bool attack{},rotation{},limited{};size_t states{};};
// Normal-edge existential instruction paths and statically bound archive-local calls.
// Not stack/data-flow verification, proof of predicate dependence, dispatch
// registration, runtime execution or intent. Unknown calls add no API roles.
inline CombatCodeResult ReviewCombatClasses(const std::vector<const CombatClassCode*>& classes,const std::map<CombatMethodKey,uint16_t>& aliases,CombatBudget& budget){
    CombatCodeResult result;
    if(classes.size()>256){result.limited=true;++budget.limited;return result;}
    std::map<std::string,size_t> ownerCounts;for(const auto* c:classes)++ownerCounts[c->name];
    std::vector<const CombatMethodCode*> allMethods;std::vector<const CombatClassCode*> owners;
    for(const auto* c:classes){if(ownerCounts[c->name]!=1||c->methods.size()>128){result.limited=true;++budget.limited;continue;}
        for(const auto& m:c->methods){if(allMethods.size()>=2048){result.limited=true;++budget.limited;return result;}allMethods.push_back(&m);owners.push_back(c);}}
    struct Graph {JvmDecodedCode decoded;std::map<size_t,size_t> index;std::map<size_t,const CombatOperation*> operations;};
    std::vector<Graph> graphs(allMethods.size());std::map<CombatMethodKey,size_t> methods;std::set<CombatMethodKey> duplicateMethods;
    for(size_t i=0;i<allMethods.size();++i){const auto& m=*allMethods[i];if(m.flags&(0x100|0x400))continue;auto& g=graphs[i];g.decoded=DecodeJvmCode(std::span(reinterpret_cast<const unsigned char*>(m.body.data()),m.body.size()),m.handlers);
        if(!g.decoded.valid||!g.decoded.completeFlow)continue;
        for(size_t n=0;n<g.decoded.steps.size();++n)g.index.emplace(g.decoded.steps[n].pc,n);
        for(const auto& op:m.operations)g.operations.emplace(op.pc,&op);
        const CombatMethodKey key{owners[i]->name,m.name,m.descriptor};if(!methods.emplace(key,i).second)duplicateMethods.insert(key);
    }
    for(const auto& key:duplicateMethods)methods.erase(key);
    struct State{size_t method{},pc{};uint16_t roles{};std::vector<std::pair<size_t,size_t>> returns;};
    std::vector<State> pending;for(size_t i=0;i<allMethods.size();++i)if(!duplicateMethods.contains({owners[i]->name,allMethods[i]->name,allMethods[i]->descriptor})&&graphs[i].index.contains(0))pending.push_back({i,0,0,{}});
    using Identity=std::tuple<size_t,size_t,uint16_t,std::vector<std::pair<size_t,size_t>>>;std::set<Identity> seen;
    constexpr uint16_t attack=CombatCrosshair|CombatEntityHit|CombatAttack|CombatBranch;
    constexpr uint16_t rotation=CombatSelection|CombatAngle|CombatYaw|CombatPitch|CombatBranch;
    while(!pending.empty()){
        if(!budget.states||!budget.edges||result.states>=131072){result.limited=true;++budget.limited;break;}
        auto state=std::move(pending.back());pending.pop_back();
        if(!seen.emplace(state.method,state.pc,state.roles,state.returns).second)continue;
        --budget.states;++result.states;
        const auto& m=*allMethods[state.method];const auto& g=graphs[state.method];auto stepAt=g.index.find(state.pc);if(stepAt==g.index.end())continue;
        const auto& step=g.decoded.steps[stepAt->second];if(!step.reachable)continue;const auto op=step.opcode;const auto next=state.pc+step.length;
        if((op>=0x99&&op<=0xa6)||op==0xc6||op==0xc7||op==0xaa||op==0xab)state.roles|=CombatBranch;
        if(auto at=g.operations.find(state.pc);at!=g.operations.end()){
            const auto& event=*at->second;state.roles|=event.roles;
            const auto alias=aliases.find(CombatKey(event.call));if(alias!=aliases.end()&&ownerCounts.contains(event.call.owner)&&ownerCounts.at(event.call.owner)==1&&event.opcode==0xb9&&event.tag==11)state.roles|=alias->second;
            {auto target=methods.find(CombatKey(event.call));
                if(target!=methods.end()&&graphs[target->second].index.contains(0)){
                    const auto flags=allMethods[target->second]->flags;const bool sameOwner=owners[target->second]->name==owners[state.method]->name;
                    const bool accessible=!(flags&2)||sameOwner;
                    const bool bound=event.tag==10&&accessible&&!(flags&(0x100|0x400))&&((event.opcode==0xb8&&(flags&8))||
                        (sameOwner&&event.opcode==0xb7&&!(flags&8))||
                        (event.opcode==0xb6&&!(flags&8)&&((sameOwner&&(flags&2))||(flags&16)||(owners[target->second]->flags&16))));
                    if(bound&&state.returns.size()<4){state.returns.emplace_back(state.method,next);state.method=target->second;state.pc=0;pending.push_back(std::move(state));continue;}
                    if(bound){result.limited=true;++budget.limited;continue;}
                }
            }
        }
        result.attack|=(state.roles&attack)==attack&&(state.roles&(CombatCooldown|CombatClock));result.rotation|=(state.roles&rotation)==rotation;
        if(result.attack&&result.rotation)break;
        auto enqueue=[&](size_t pc){if(!budget.edges||pending.size()>=32768){result.limited=true;return;}--budget.edges;if(g.index.contains(pc)){auto copy=state;copy.pc=pc;pending.push_back(std::move(copy));}};
        auto s2=[&](size_t at){return int16_t((uint16_t(uint8_t(m.body[at]))<<8)|uint8_t(m.body[at+1]));};
        auto s4=[&](size_t at){uint32_t n=0;for(size_t i=0;i<4;++i)n=(n<<8)|uint8_t(m.body[at+i]);return int32_t(n);};
        auto relative=[&](int32_t offset){const auto pc=int64_t(state.pc)+offset;if(pc>=0)enqueue(size_t(pc));};
        if(op>=0xac&&op<=0xb1){if(!state.returns.empty()){auto [caller,pc]=state.returns.back();state.returns.pop_back();state.method=caller;state.pc=pc;pending.push_back(std::move(state));}continue;}
        if(op==0xbf)continue;
        if(op==0xa7||op==0xc8){relative(op==0xa7?s2(state.pc+1):s4(state.pc+1));continue;}
        if(op==0xaa||op==0xab){const auto base=state.pc+1+(4-(state.pc+1)%4)%4;relative(s4(base));
            if(op==0xaa){const auto count=int64_t(s4(base+8))-s4(base+4)+1;for(int64_t i=0;i<count;++i)relative(s4(base+12+size_t(i)*4));}
            else for(int32_t i=0;i<s4(base+4);++i)relative(s4(base+12+size_t(i)*8));continue;
        }
        if((op>=0x99&&op<=0xa6)||op==0xc6||op==0xc7)relative(s2(state.pc+1));
        enqueue(next);
    }
    if(result.limited&&!budget.limited)++budget.limited;
    return result;
}
inline CombatCodeResult ReviewCombatCode(const CombatClassCode& c,const std::map<CombatMethodKey,uint16_t>& aliases,CombatBudget& budget){return ReviewCombatClasses({&c},aliases,budget);}
inline CombatCodeResult ReviewCombatArchive(const std::vector<CombatClassCode>& classes,const std::map<CombatMethodKey,uint16_t>& aliases,CombatBudget& budget){std::vector<const CombatClassCode*> references;for(const auto& c:classes)references.push_back(&c);return ReviewCombatClasses(references,aliases,budget);}
}
