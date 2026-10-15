#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace scanner {
struct JvmMethodReference {std::string owner,name,descriptor;};
enum JvmCallRole : uint32_t {JvmNoRole=0,JvmAcquire=1,JvmDecode=2,JvmDefine=4,JvmHiddenDefine=8,JvmNativeLoad=16,JvmTransform=32,
    JvmAttach=64,JvmAgentLoad=128,JvmCodeSource=256,JvmDeleteRequest=512,JvmMapLookup=1024,JvmCompile=2048};
inline uint32_t JvmInvocationRoles(const JvmMethodReference& call){
    const auto& owner=call.owner;const auto& name=call.name;const auto& signature=call.descriptor;
    if(owner=="java/util/Map"&&name=="get"&&signature=="(Ljava/lang/Object;)Ljava/lang/Object;")return JvmMapLookup;
    if(owner=="javax/tools/ToolProvider"&&name=="getSystemJavaCompiler"&&signature=="()Ljavax/tools/JavaCompiler;")return JvmCompile;
    if(owner=="java/net/URL"&&name=="openStream"&&signature=="()Ljava/io/InputStream;")return JvmAcquire;
    if(owner=="java/nio/file/Files"&&name=="readAllBytes"&&signature=="(Ljava/nio/file/Path;)[B")return JvmAcquire;
    if(owner=="java/util/Base64$Decoder"&&name=="decode"&&(signature=="([B)[B"||signature=="(Ljava/lang/String;)[B"))return JvmDecode;
    if(owner=="javax/crypto/Cipher"&&name=="doFinal"&&(signature=="([B)[B"||signature=="([BII)[B"))return JvmDecode;
    if(owner=="java/lang/invoke/MethodHandles$Lookup"&&name=="defineClass"&&signature=="([B)Ljava/lang/Class;")return JvmDefine;
    if(owner=="java/lang/invoke/MethodHandles$Lookup"&&name=="defineHiddenClass"&&signature=="([BZ[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)Ljava/lang/invoke/MethodHandles$Lookup;")return JvmDefine|JvmHiddenDefine;
    if(owner=="java/lang/invoke/MethodHandles$Lookup"&&name=="defineHiddenClassWithClassData"&&signature=="([BLjava/lang/Object;Z[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)Ljava/lang/invoke/MethodHandles$Lookup;")return JvmDefine|JvmHiddenDefine;
    if(owner=="java/lang/ClassLoader"&&name=="defineClass"&&(signature=="([BII)Ljava/lang/Class;"||signature=="(Ljava/lang/String;[BII)Ljava/lang/Class;"||signature=="(Ljava/lang/String;[BIILjava/security/ProtectionDomain;)Ljava/lang/Class;"))return JvmDefine;
    if((owner=="java/lang/System"||owner=="java/lang/Runtime")&&(name=="load"||name=="loadLibrary")&&signature=="(Ljava/lang/String;)V")return JvmNativeLoad;
    if(owner=="java/lang/instrument/Instrumentation"&&((name=="redefineClasses"&&signature=="([Ljava/lang/instrument/ClassDefinition;)V")||
       (name=="retransformClasses"&&signature=="([Ljava/lang/Class;)V")))return JvmTransform;
    if(owner=="com/sun/tools/attach/VirtualMachine"){
        if(name=="attach"&&(signature=="(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;"||
            signature=="(Lcom/sun/tools/attach/VirtualMachineDescriptor;)Lcom/sun/tools/attach/VirtualMachine;"))return JvmAttach;
        if((name=="loadAgent"||name=="loadAgentLibrary"||name=="loadAgentPath")&&
            (signature=="(Ljava/lang/String;)V"||signature=="(Ljava/lang/String;Ljava/lang/String;)V"))return JvmAgentLoad;
    }
    if((owner=="java/security/ProtectionDomain"&&name=="getCodeSource"&&signature=="()Ljava/security/CodeSource;")||
       (owner=="java/security/CodeSource"&&name=="getLocation"&&signature=="()Ljava/net/URL;"))return JvmCodeSource;
    if(owner=="java/io/File"&&((name=="delete"&&signature=="()Z")||(name=="deleteOnExit"&&signature=="()V")))return JvmDeleteRequest;
    if(owner=="java/nio/file/Files"&&((name=="delete"&&signature=="(Ljava/nio/file/Path;)V")||
       (name=="deleteIfExists"&&signature=="(Ljava/nio/file/Path;)Z")))return JvmDeleteRequest;
    return JvmNoRole;
}
inline bool JvmKnownApiInvocationKind(const JvmMethodReference& call,uint8_t opcode,uint32_t constantTag){
    if(JvmInvocationRoles(call)==JvmNoRole)return true;
    if(call.owner=="java/lang/instrument/Instrumentation"||call.owner=="java/util/Map")return opcode==0xb9&&constantTag==11;
    if(constantTag!=10)return false;
    const bool isStatic=call.owner=="java/lang/System"||call.owner=="java/nio/file/Files"||call.owner=="javax/tools/ToolProvider"||
        (call.owner=="com/sun/tools/attach/VirtualMachine"&&call.name=="attach");
    return isStatic?opcode==0xb8:(opcode==0xb6||opcode==0xb7);
}
inline std::vector<std::string> JvmMethodCapabilityReviews(const std::vector<JvmMethodReference>& invocations){
    uint32_t roles=0;for(const auto& call:invocations)roles|=JvmInvocationRoles(call);
    std::vector<std::string> messages;
    if((roles&JvmDefine)&&(roles&(JvmAcquire|JvmDecode)))messages.push_back("Bytecode acquisition/decoding and class definition in one method (review)");
    if((roles&JvmHiddenDefine)&&(roles&JvmNativeLoad))messages.push_back("Native loading and hidden-class definition in one method (review)");
    if((roles&JvmTransform)&&(roles&(JvmAcquire|JvmDecode)))messages.push_back("Bytecode acquisition/decoding and instrumentation in one method (review)");
    if((roles&JvmAttach)&&(roles&JvmAgentLoad))messages.push_back("JVM attach and agent-loading calls in one method (review)");
    if((roles&JvmCodeSource)&&(roles&JvmDeleteRequest))messages.push_back("Code-source lookup and file-deletion requests in one method (review)");
    if((roles&JvmMapLookup)&&(roles&JvmDefine))messages.push_back("Map lookup and inherited class definition in one method (review)");
    return messages;
}
struct JvmMethodCodeEvidence {std::string method;std::vector<JvmMethodReference> calls;};
}
