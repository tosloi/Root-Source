#pragma once
#include "scanner/JvmCodeCapabilities.hpp"
#include <string>
#include <vector>
#include <stdexcept>
namespace injection_fixture {
struct Call {scanner::JvmMethodReference method;unsigned opcode=0xb6,tag=10;};
inline std::vector<Call> Calls(const std::string& mode){
 const Call decode{{"java/util/Base64$Decoder","decode","([B)[B"}};
 const Call define{{"java/lang/invoke/MethodHandles$Lookup","defineClass","([B)Ljava/lang/Class;"}};
 if(mode=="unsafe")return {decode,{{"jdk/internal/misc/Unsafe","defineClass","(Ljava/lang/String;[BIILjava/lang/ClassLoader;Ljava/security/ProtectionDomain;)Ljava/lang/Class;"}}};
 if(mode=="anonymous")return {decode,{{"sun/misc/Unsafe","defineAnonymousClass","(Ljava/lang/Class;[B[Ljava/lang/Object;)Ljava/lang/Class;"}}};
 if(mode=="compiler")return {{{"javax/tools/JavaCompiler","getTask","(Ljava/io/Writer;Ljavax/tools/JavaFileManager;Ljavax/tools/DiagnosticListener;Ljava/lang/Iterable;Ljava/lang/Iterable;Ljava/lang/Iterable;)Ljavax/tools/JavaCompiler$CompilationTask;"},0xb9,11},
  {{"javax/tools/JavaCompiler$CompilationTask","call","()Ljava/lang/Boolean;"},0xb9,11},define};
 if(mode=="classpath")return {{{"java/lang/instrument/Instrumentation","appendToSystemClassLoaderSearch","(Ljava/util/jar/JarFile;)V"},0xb9,11},
  {{"java/lang/Class","forName","(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;"},0xb8,10}};
 if(mode=="transformer")return {{{"java/lang/instrument/Instrumentation","addTransformer","(Ljava/lang/instrument/ClassFileTransformer;Z)V"},0xb9,11},
  {{"java/lang/instrument/Instrumentation","retransformClasses","([Ljava/lang/Class;)V"},0xb9,11}};
 return {};
}
inline void U2(std::string& out,unsigned v){out+=char(v>>8);out+=char(v);}
inline void U4(std::string& out,unsigned v){out+=char(v>>24);out+=char(v>>16);out+=char(v>>8);out+=char(v);}
// Inert Code-attribute fixtures. These bytes are parsed, never loaded or run.
inline std::string Class(std::vector<Call> calls,const std::string& variant="normal"){
 std::vector<std::string> cp;auto add=[&](std::string b){cp.push_back(std::move(b));return unsigned(cp.size());};
 auto utf=[&](const std::string& s){std::string b(1,1);U2(b,unsigned(s.size()));return add(b+s);};
 auto cls=[&](const std::string& s){auto t=utf(s);std::string b(1,7);U2(b,t);return add(b);};
 auto own=cls("fixture/InjectionReview"),super=cls("java/lang/Object"),methodName=utf("inspect"),descriptor=utf("()V"),codeName=utf("Code");
 std::string code;if(variant=="unreachable")code+=char(0xb1);
 for(auto call:calls){
  if(variant=="lookalike")call.method.owner="example/"+call.method.owner;
  if(variant=="wrong-descriptor")call.method.descriptor="()V";
  auto owner=cls(call.method.owner),name=utf(call.method.name),desc=utf(call.method.descriptor);std::string nt(1,12);U2(nt,name);U2(nt,desc);auto pair=add(nt);
  std::string ref(1,char(call.tag));U2(ref,owner);U2(ref,pair);auto constant=add(ref);
  if(variant=="unused")continue;
  unsigned arguments=call.opcode==0xb8?0:1;
  if(call.opcode!=0xb8)code+=char(1);
  const auto& d=call.method.descriptor;size_t p=1;
  while(p<d.size()&&d[p]!=')'){
   bool reference=false;while(d[p]=='['){reference=true;++p;}
   char type=d[p++];if(type=='L'){reference=true;auto end=d.find(';',p);if(end==d.npos)throw std::runtime_error("bad fixture descriptor");p=end+1;}
   code+=char(reference?1:type=='J'?9:type=='D'?14:type=='F'?11:3);arguments+=(type=='J'||type=='D')&&!reference?2:1;
  }
  unsigned opcode=variant=="wrong-kind"?(call.opcode==0xb8?0xb6:0xb8):call.opcode;
  code+=char(opcode);U2(code,constant);if(opcode==0xb9){code+=char(arguments);code+=char(0);}
  auto result=d.substr(d.find(')')+1);if(result!="V")code+=char(result=="J"||result=="D"?0x58:0x57);
 }
 code+=char(0xb1);if(variant=="truncated-code")code=std::string("\xb6\x00",2);
 std::string attribute;U2(attribute,16);U2(attribute,0);U4(attribute,unsigned(code.size()));attribute+=code;U2(attribute,0);U2(attribute,0);
 std::string b("\xca\xfe\xba\xbe",4);U2(b,0);U2(b,52);U2(b,unsigned(cp.size()+1));for(const auto& item:cp)b+=item;
 U2(b,0x21);U2(b,own);U2(b,super);U2(b,0);U2(b,0);U2(b,1);U2(b,0x09);U2(b,methodName);U2(b,descriptor);U2(b,1);U2(b,codeName);U4(b,unsigned(attribute.size()));b+=attribute;U2(b,0);return b;
}
inline std::string AgentClass(const std::string& root,const std::string& role,const std::string& variant="normal"){
 struct Method{std::string name,descriptor;std::vector<Call> calls;};
 const std::string entry="(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V";
 std::string name=root+"/agent/"+(role=="loader"?"script/ScriptClassLoader":role=="boot"?"Boot":"d");
 std::string super=role=="loader"?"java/lang/ClassLoader":"java/lang/Object";
 std::string dotted=root;for(auto& c:dotted)if(c=='/')c='.';
 std::vector<std::string> literals;
 std::vector<Method> methods;
 if(role=="boot"){
  literals={dotted+".agent.jar",dotted+".agent.build",dotted+".agent.d"};
  methods={{"agentmain",entry,{}},{"premain",entry,{}}};
  if(variant=="wrong-properties")literals={"unrelated.agent.jar","unrelated.agent.build","unrelated.agent.d"};
  if(variant=="missing-entry")methods.pop_back();
 }
 if(role=="loader"){
  methods={{"findClass","(Ljava/lang/String;)Ljava/lang/Class;",{
   {{"java/util/Map","get","(Ljava/lang/Object;)Ljava/lang/Object;"},0xb9,11},
   {{name,"defineClass","(Ljava/lang/String;[BII)Ljava/lang/Class;"},0xb6,10}}}};
  if(variant=="wrong-super")super="example/OrdinaryObject";
 }
 if(role=="dispatch"){
  methods={{"agentmain",entry,{}},{"premain",entry,{}},{"handle",entry,{
   {{root+"/agent/Bridge","connect","(Ljava/lang/String;I)V"},0xb8,10},
   {{root+"/agent/c","execute","(Ljava/lang/String;Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V"},0xb8,10},
   {{root+"/agent/TraceScrubber","scrubNowAndSoon","()I"},0xb8,10}}}};
 }
 std::vector<std::string> cp;auto add=[&](std::string b){cp.push_back(std::move(b));return unsigned(cp.size());};
 auto utf=[&](const std::string& s){std::string b(1,1);U2(b,unsigned(s.size()));return add(b+s);};
 auto cls=[&](const std::string& s){auto t=utf(s);std::string b(1,7);U2(b,t);return add(b);};
 auto own=cls(name),parent=cls(super),codeName=utf("Code");
 for(const auto& text:literals){auto t=utf(text);std::string b(1,8);U2(b,t);add(b);}
 std::vector<std::string> encoded;
 for(const auto& m:methods){auto nm=utf(m.name),desc=utf(m.descriptor);std::string code;
  if(variant=="unreachable"&&!m.calls.empty()){if(m.descriptor.ends_with("V"))code+=char(0xb1);else code.append("\x01\xb0",2);}
  for(const auto& call:m.calls){auto owner=cls(call.method.owner),api=utf(call.method.name),signature=utf(call.method.descriptor);
   std::string nt(1,12);U2(nt,api);U2(nt,signature);auto pair=add(nt);std::string ref(1,char(call.tag));U2(ref,owner);U2(ref,pair);auto index=add(ref);
   if(variant=="unused")continue;
   unsigned arguments=call.opcode==0xb8?0:1;if(call.opcode!=0xb8)code+=char(1);
   size_t p=1;while(call.method.descriptor[p]!=')'){bool reference=false;while(call.method.descriptor[p]=='['){reference=true;++p;}
    char type=call.method.descriptor[p++];if(type=='L'){reference=true;p=call.method.descriptor.find(';',p)+1;}code+=char(reference?1:3);++arguments;}
   code+=char(call.opcode);U2(code,index);if(call.opcode==0xb9){code+=char(arguments);code+=char(0);}
   if(!call.method.descriptor.ends_with("V"))code+=char(0x57);
  }
  if(m.descriptor.ends_with("V"))code+=char(0xb1);else code.append("\x01\xb0",2);
  std::string attribute;U2(attribute,16);U2(attribute,4);U4(attribute,unsigned(code.size()));attribute+=code;U2(attribute,0);U2(attribute,0);
  std::string b;U2(b,m.name=="findClass"?0x04:variant=="instance-entry"?0x01:0x09);U2(b,nm);U2(b,desc);U2(b,1);U2(b,codeName);U4(b,unsigned(attribute.size()));b+=attribute;encoded.push_back(std::move(b));
 }
 std::string b("\xca\xfe\xba\xbe",4);U2(b,0);U2(b,52);U2(b,unsigned(cp.size()+1));for(const auto& item:cp)b+=item;
 U2(b,0x21);U2(b,own);U2(b,parent);U2(b,0);U2(b,0);U2(b,unsigned(encoded.size()));for(const auto& method:encoded)b+=method;U2(b,0);return b;
}

inline std::string DeclarationHeavyClass(){
 std::vector<std::string> cp;auto utf=[&](const std::string& s){std::string b(1,1);U2(b,unsigned(s.size()));cp.push_back(b+s);return unsigned(cp.size());};
 auto cls=[&](const std::string& s){auto t=utf(s);std::string b(1,7);U2(b,t);cp.push_back(b);return unsigned(cp.size());};
 const auto own=cls("fixture/Declarations"),super=cls("java/lang/Object");std::vector<unsigned> names,descriptors;
 for(unsigned i=0;i<64;++i){names.push_back(utf("method"+std::to_string(i)+std::string(1015,'x')));descriptors.push_back(utf("(Lfixture/Type"+std::to_string(i)+std::string(1005,'x')+";)V"));}
 std::string b("\xca\xfe\xba\xbe",4);U2(b,0);U2(b,52);U2(b,unsigned(cp.size()+1));for(const auto& c:cp)b+=c;
 U2(b,0x21);U2(b,own);U2(b,super);U2(b,0);U2(b,0);U2(b,4096);
 for(auto name:names)for(auto descriptor:descriptors){U2(b,0x109);U2(b,name);U2(b,descriptor);U2(b,0);}U2(b,0);return b;
}

}
