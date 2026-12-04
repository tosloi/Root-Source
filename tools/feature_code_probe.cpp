#include "scanner/ClassAnalysis.hpp"
#include "json.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
int main(int argc,char**argv){if(argc!=2)return 2;using Json=nlohmann::json;Json rows=Json::array();for(const auto& file:std::filesystem::recursive_directory_iterator(argv[1]))if(file.is_regular_file()&&file.path().extension()==".class"){
 try{std::ifstream f(file.path(),std::ios::binary);std::string bytes((std::istreambuf_iterator<char>(f)),{});size_t code=32*1024*1024,literal=1024*1024,builder=1024*1024;scanner::CombatBudget budget;auto info=scanner::class_analysis::ParseClass(bytes,code,literal,builder,&budget);auto review=scanner::ReviewCombatCode(info.combat,{},budget);rows.push_back({{"file",file.path().string()},{"class",info.internalName},{"extent",info.extent},{"bytes",bytes.size()},{"methods",info.combat.methods.size()},{"rotation",review.rotation},{"attack",review.attack},{"limited",review.limited||budget.limited!=0}});}catch(const std::exception&e){rows.push_back({{"file",file.path().string()},{"error",e.what()}});}}
 std::cout<<rows.dump(2)<<"\n";return 0;}
