#include "scanner/ClassAnalysis.hpp"
#include <iostream>
#include <stdexcept>
#include <filesystem>
#include <fstream>
namespace {
void U2(std::string& s,unsigned n){s+=char(n>>8);s+=char(n);}
void U4(std::string& s,unsigned n){U2(s,n>>16);U2(s,n);}
struct Class {
 std::vector<std::string> pool;struct Method {unsigned name{},descriptor{},flags{};std::string body;};std::vector<Method> methods;
 unsigned Add(std::string b){pool.push_back(std::move(b));return unsigned(pool.size());}
 unsigned Utf(const std::string& s){std::string b(1,1);U2(b,unsigned(s.size()));return Add(b+s);}
 unsigned Cls(const std::string& s){auto n=Utf(s);std::string b(1,7);U2(b,n);return Add(b);}
 unsigned Ref(const scanner::JvmMethodReference& r,unsigned tag=10){auto o=Cls(r.owner),n=Utf(r.name),d=Utf(r.descriptor);std::string nt(1,12);U2(nt,n);U2(nt,d);auto index=Add(nt);std::string b(1,char(tag));U2(b,o);U2(b,index);return Add(b);}
 void MethodBody(std::string name,std::string desc,std::string body,unsigned flags=9){methods.push_back({Utf(name),Utf(desc),flags,std::move(body)});}
 std::string Bytes(const std::string& ownName="fixture/Unlabelled"){const auto own=Cls(ownName),super=Cls("java/lang/Object"),code=Utf("Code");std::string b("\xca\xfe\xba\xbe",4);U2(b,0);U2(b,49);U2(b,unsigned(pool.size()+1));for(const auto& p:pool)b+=p;
  U2(b,0x31);U2(b,own);U2(b,super);U2(b,0);U2(b,0);U2(b,unsigned(methods.size()));
  for(const auto& m:methods){U2(b,m.flags);U2(b,m.name);U2(b,m.descriptor);U2(b,1);U2(b,code);std::string a;U2(a,8);U2(a,2);U4(a,unsigned(m.body.size()));a+=m.body;U2(a,0);U2(a,0);U4(b,unsigned(a.size()));b+=a;}U2(b,0);return b;
 }
};
void Invoke(std::string& b,unsigned ref,unsigned opcode=0xb6){b+=char(opcode);U2(b,ref);if(opcode==0xb9)b.append("\x01\x00",2);}
std::string Fixture(const std::string& mode,bool wrongAngle=false){Class c;
 const auto target=c.Ref({mode=="wrong-owner"?"example/MinecraftClient":"net/minecraft/class_310","field_1765","Lnet/minecraft/class_239;"},9);
 const auto entity=c.Ref({"net/minecraft/class_3966","method_17782","()Lnet/minecraft/class_1297;"});
 const auto cooldown=c.Ref({"net/minecraft/class_746","method_7261",mode=="wrong-descriptor"?"()F":"(F)F"});
 const auto attack=c.Ref({"net/minecraft/class_310","method_1536","()Z"});
 const auto helper=c.Ref({"fixture/Unlabelled","z","()V"});
 scanner::JvmMethodReference selection{"net/minecraft/class_638","method_18112","()Ljava/lang/Iterable;"};
 if(mode=="aim-players")selection={"net/minecraft/class_638","method_18456","()Ljava/util/List;"};
 if(mode=="aim-by-class")selection={"net/minecraft/class_638","method_8390","(Ljava/lang/Class;Lnet/minecraft/class_238;Ljava/util/function/Predicate;)Ljava/util/List;"};
 if(mode=="aim-nearby")selection={"net/minecraft/class_638","method_8335","(Lnet/minecraft/class_1297;Lnet/minecraft/class_238;)Ljava/util/List;"};
 if(mode=="aim-named-nearby")selection={"net/minecraft/client/world/ClientWorld","getOtherEntities","(Lnet/minecraft/entity/Entity;Lnet/minecraft/util/math/Box;Ljava/util/function/Predicate;)Ljava/util/List;"};
 if(mode=="aim-named-by-class")selection={"net/minecraft/client/world/ClientWorld","getEntitiesByClass","(Ljava/lang/Class;Lnet/minecraft/util/math/Box;Ljava/util/function/Predicate;)Ljava/util/List;"};
 const auto select=c.Ref(selection);
 const auto angle=c.Ref({wrongAngle?"fixture/Math":mode=="aim-math-helper"?"net/minecraft/class_3532":mode=="aim-strict-math"?"java/lang/StrictMath":"java/lang/Math",mode=="aim-math-helper"?"method_15349":"atan2","(DD)D"});
 const auto yaw=c.Ref({"net/minecraft/class_746","method_36457","(F)V"});
 const auto pitch=c.Ref({"net/minecraft/class_746","method_36456","(F)V"});
 auto targeting=[&]{std::string b(1,1);b+=char(0xb4);U2(b,target);b+=char(0x57);b+=char(1);Invoke(b,entity);b+=char(0x57);if(mode.starts_with("timer-")){Invoke(b,c.Ref({mode=="timer-wrong-owner"?"fixture/Clock":"java/lang/System","nanoTime","()J"}),0xb8);b+=char(0x58);}else {b.append("\x01\x0b",2);Invoke(b,cooldown);b+=char(0x57);}return b;};
 auto firing=[&]{std::string b(1,1);Invoke(b,attack,mode=="wrong-kind"?0xb8:0xb6);b+=char(0x57);return b;};
 auto conditional=[&](std::string tail){std::string b("\x1a\x99",2);U2(b,unsigned(3+tail.size()));return b+tail+char(0xb1);};
 std::string body;
 if(mode=="unused")body+=char(0xb1);
 else if(mode=="unreachable")body=std::string(1,char(0xb1))+targeting()+conditional(firing());
 else if(mode=="split"){body=targeting()+char(0xb1);c.MethodBody("other","(I)V",conditional(firing()));}
 else if(mode=="disjoint"){const auto a=targeting()+char(0xb1);body.append("\x1a\x99",2);U2(body,unsigned(a.size()+3));body+=a+firing()+char(0xb1);}
 else if(mode=="helper"){std::string call;Invoke(call,helper,0xb8);body=targeting()+conditional(call);c.MethodBody("z","()V",firing()+char(0xb1));}
 else if(mode=="rotation"||mode=="one-axis"||mode.starts_with("aim-")){
  std::string tail(1,1);if(mode=="aim-by-class"||mode=="aim-named-by-class"||mode=="aim-named-nearby")tail.append(3,char(1));if(mode=="aim-nearby")tail.append(2,char(1));Invoke(tail,select);tail+=char(0x57);tail.append("\x0e\x0e",2);Invoke(tail,angle,0xb8);tail+=char(0x58);if(mode=="aim-combined-rotation"){tail.append("\x01\x0b\x0b",3);Invoke(tail,c.Ref({"net/minecraft/class_746","method_5710","(FF)V"}));}
  else if(mode=="aim-look-delta"){tail.append("\x01\x0e\x0e",3);Invoke(tail,c.Ref({"net/minecraft/class_746","method_5872","(DD)V"}));}
  else if(mode=="aim-field-writes"){for(auto field:{"field_6031","field_5965"}){tail.append("\x01\x0b",2);tail+=char(0xb5);U2(tail,c.Ref({"net/minecraft/class_746",field,"F"},9));}}
  else {tail.append("\x01\x0b",2);Invoke(tail,yaw);if(mode!="one-axis"){tail.append("\x01\x0b",2);Invoke(tail,pitch);}}body=conditional(tail);
 }else body=targeting()+conditional(firing());
 c.MethodBody("q","(I)V",body);return c.Bytes();
}
std::pair<std::string,std::string> ArchiveFixture(){Class a,b;
 const auto target=a.Ref({"net/minecraft/class_310","field_1765","Lnet/minecraft/class_239;"},9);
 const auto entity=a.Ref({"net/minecraft/class_3966","method_17782","()Lnet/minecraft/class_1297;"});
 const auto cooldown=a.Ref({"net/minecraft/class_746","method_7261","(F)F"});
 const auto helper=a.Ref({"fixture/Beta","z","()V"});
 std::string code(1,1);code+=char(0xb4);U2(code,target);code+=char(0x57);code+=char(1);Invoke(code,entity);code+=char(0x57);code.append("\x01\x0b",2);Invoke(code,cooldown);code+=char(0x57);
 code.append("\x1a\x99",2);U2(code,6);Invoke(code,helper,0xb8);code+=char(0xb1);a.MethodBody("q","(I)V",code);
 const auto attack=b.Ref({"net/minecraft/class_310","method_1536","()Z"});std::string fire(1,1);Invoke(fire,attack);fire+=char(0x57);fire+=char(0xb1);b.MethodBody("z","()V",fire);
 return {a.Bytes("fixture/Alpha"),b.Bytes("fixture/Beta")};
}
std::string Bridge(bool annotation=true,bool target=true,bool abstract=true){Class c;const auto own=c.Cls("fixture/Bridge"),super=c.Cls("java/lang/Object");const auto name=c.Utf("invokeDoAttack"),desc=c.Utf("()Z"),ann=c.Utf("RuntimeInvisibleAnnotations"),invoker=c.Utf(annotation?"Lorg/spongepowered/asm/mixin/gen/Invoker;":"Lfixture/Invoker;"),mixin=c.Utf("Lorg/spongepowered/asm/mixin/Mixin;"),value=c.Utf("value"),client=c.Utf(target?"Lnet/minecraft/class_310;":"Lfixture/Client;");
 std::string b("\xca\xfe\xba\xbe",4);U2(b,0);U2(b,49);U2(b,unsigned(c.pool.size()+1));for(const auto& p:c.pool)b+=p;U2(b,0x601);U2(b,own);U2(b,super);U2(b,0);U2(b,0);U2(b,1);U2(b,abstract?0x401:1);U2(b,name);U2(b,desc);U2(b,1);U2(b,ann);U4(b,6);U2(b,1);U2(b,invoker);U2(b,0);U2(b,1);U2(b,ann);U4(b,14);U2(b,1);U2(b,mixin);U2(b,1);U2(b,value);b+=char('[');U2(b,1);b+=char('c');U2(b,client);return b;
}
}
int main(int argc,char** argv){try{unsigned checks=0;auto expect=[&](bool ok,const char* why){++checks;if(!ok)throw std::runtime_error(why);};using namespace scanner;
 for(const auto& mode:{"direct","helper","unused","unreachable","split","disjoint","wrong-owner","wrong-descriptor","wrong-kind","rotation","one-axis"}){
  size_t code=32*1024*1024,literal=16*1024*1024,builder=16*1024*1024;CombatBudget budget;
  const auto info=class_analysis::ParseClass(Fixture(mode),code,literal,builder,&budget);const auto result=ReviewCombatCode(info.combat,{},budget);
  expect(result.attack==(std::string(mode)=="direct"||std::string(mode)=="helper"),mode);
  expect(result.rotation==(std::string(mode)=="rotation"),"both axes and targeting/math must share a path");
 }
 for(unsigned mode=0;mode<4;++mode){size_t a=100000,b=100000,c=100000;CombatBudget budget;auto info=class_analysis::ParseClass(Bridge(mode!=1,mode!=2,mode!=3),a,b,c,&budget);
  expect(info.combat.aliases.size()==(mode==0?1:0),"only a parsed abstract client Mixin/Invoker bridge gets a role");}
 {size_t a=100000,b=100000,c=100000;CombatBudget budget;budget.bytes=0;auto info=class_analysis::ParseClass(Fixture("direct"),a,b,c,&budget);
  expect(info.combat.methods.empty()&&budget.limited,"exhausted storage is incomplete coverage");}
 {size_t a=100000,b=100000,c=100000;CombatBudget budget;auto info=class_analysis::ParseClass(Fixture("direct"),a,b,c,&budget);budget.states=0;auto result=ReviewCombatCode(info.combat,{},budget);
  expect(result.limited&&!result.attack&&!result.rotation,"exhausted path work cannot assert a pattern");}
 expect(!CombatInvocationRole({"example/Player","setYaw","(F)V"})&&!CombatInvocationRole({"net/minecraft/class_746","method_36457","(D)V"}),"API owner and descriptor are required");
 {size_t a=100000,b=100000,c=100000;CombatBudget budget;auto info=class_analysis::ParseClass(Fixture("direct"),a,b,c,&budget);
  info.combat.name="net/minecraft/unrelated/VisualHelper";expect(ReviewCombatCode(info.combat,{},budget).attack,"a module cannot gain trust by borrowing a Minecraft package");}
 {const auto [alpha,beta]=ArchiveFixture();size_t a=100000,b=100000,c=100000;CombatBudget parseBudget;
  const auto one=class_analysis::ParseClass(alpha,a,b,c,&parseBudget),two=class_analysis::ParseClass(beta,a,b,c,&parseBudget);
  CombatBudget isolated;expect(!ReviewCombatCode(one.combat,{},isolated).attack&&!ReviewCombatCode(two.combat,{},isolated).attack,"neither isolated class meets the combat pattern");
  std::vector<CombatClassCode> program{one.combat,two.combat};CombatBudget linked;expect(ReviewCombatArchive(program,{},linked).attack,"typed cross-class static helper connects the pattern");
  for(unsigned mode=0;mode<8;++mode){auto changed=program;
   if(mode==0)changed.pop_back();
   if(mode==1)changed[1].methods[0].descriptor="(I)V";
   if(mode==2)changed[1].methods[0].flags=0xb; // cross-owner private static
   if(mode==3)changed[1].methods[0].flags=1; // static invocation cannot call instance method
   if(mode==4)changed.push_back(changed[1]);
   if(mode==5)changed[1].methods.push_back(changed[1].methods[0]);
   if(mode==6)changed[1].methods[0].flags=0x109;
   if(mode==7)changed[1].methods[0].flags=0x409;
   CombatBudget negative;expect(!ReviewCombatArchive(changed,{},negative).attack,"missing/mismatched/inaccessible/duplicate helpers cannot be resolved");
  }
  if(argc==3&&std::string(argv[1])=="--emit"){
   std::filesystem::path dir=argv[2];std::filesystem::create_directories(dir);
   std::ofstream(dir/"Alpha.class",std::ios::binary).write(alpha.data(),alpha.size());std::ofstream(dir/"Beta.class",std::ios::binary).write(beta.data(),beta.size());
  }
 }
 for(const auto* mode:{"aim-players","aim-by-class","aim-nearby","aim-named-nearby","aim-named-by-class","aim-math-helper","aim-strict-math","aim-combined-rotation","aim-look-delta","aim-field-writes"}){size_t a=1000000,b=1000000,c=1000000;CombatBudget budget;auto info=class_analysis::ParseClass(Fixture(mode),a,b,c,&budget);auto result=ReviewCombatCode(info.combat,{},budget);const bool baseline=argc==2&&std::string(argv[1])=="--gap-baseline";expect(result.rotation==!baseline,mode);expect(!result.attack,"aim variant alone is not an attack pattern");size_t na=1000000,nb=1000000,nc=1000000;CombatBudget negative;auto nonAim=class_analysis::ParseClass(Fixture(mode,true),na,nb,nc,&negative);expect(!ReviewCombatCode(nonAim.combat,{},negative).rotation,"wrong angle API owner is not aim evidence");std::cout<<mode<<" rotation="<<result.rotation<<"\n";}
 for(const auto* mode:{"timer-trigger","timer-wrong-owner"}){size_t a=1000000,b=1000000,c=1000000;CombatBudget budget;auto info=class_analysis::ParseClass(Fixture(mode),a,b,c,&budget);auto result=ReviewCombatCode(info.combat,{},budget);const bool baseline=argc==2&&std::string(argv[1])=="--trigger-baseline";expect(result.attack==(!baseline&&std::string(mode)=="timer-trigger"),mode);std::cout<<mode<<" attack="<<result.attack<<"\n";}
 if(argc==3&&std::string(argv[1])=="--emit-aim"){std::filesystem::path dir=argv[2];std::filesystem::create_directories(dir);for(bool negative:{false,true}){auto bytes=Fixture("aim-players",negative);std::ofstream(dir/(negative?"negative.class":"positive.class"),std::ios::binary).write(bytes.data(),bytes.size());}}
 std::cout<<"PASS "<<checks<<" combat typed instructions, connected helpers, disjoint/dead paths, names/descriptors/kinds, Mixin declarations and work limits; no Java executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
