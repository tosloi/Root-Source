#pragma once
#include "scanner/ClassAnalysis.hpp"
#include <mutex>
#include <chrono>
namespace observer {
struct ReviewResult {bool attack{},rotation{},limited{};std::string name;};
inline ReviewResult ReviewClass(std::string_view bytes){
 ReviewResult out;if(bytes.size()>1024*1024||bytes.size()<10){out.limited=true;return out;}
 try{size_t code=1024*1024,literals=1024*1024,builder=1024*1024;scanner::CombatBudget budget;budget.states=20000;budget.edges=40000;budget.instructions=20000;
 auto info=scanner::class_analysis::ParseClass(std::string(bytes),code,literals,builder,&budget);
 if(info.extent!=bytes.size()){out.limited=true;return out;}
 auto result=scanner::ReviewCombatCode(info.combat,{},budget);out.attack=result.attack;out.rotation=result.rotation;out.name=info.internalName;out.limited=result.limited||info.codeUnavailable||budget.limited;
 }catch(...){out.limited=true;}return out;
}
}
