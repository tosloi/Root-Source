#include <Windows.h>
#include <jvmti.h>
#include "ClassLoadReview.hpp"
#include "json.hpp"
#include <atomic>
#include <mutex>
#include <string>
using Json=nlohmann::json;
namespace {
std::mutex lock; HANDLE output=INVALID_HANDLE_VALUE;jvmtiEnv* env{};
uint64_t sequence{},birth{},bytes{};std::atomic<jlong> nextTag{1};bool limited{};
constexpr uint64_t maxRecords=100000,maxBytes=32*1024*1024;
uint64_t Now(){FILETIME t;GetSystemTimeAsFileTime(&t);return (uint64_t(t.dwHighDateTime)<<32)|t.dwLowDateTime;}
void Record(Json j) noexcept {try{std::lock_guard guard(lock);if(output==INVALID_HANDLE_VALUE||limited)return;
 if(sequence>=maxRecords||bytes>=maxBytes){limited=true;j={{"kind","limit"}};}
 j["sequence"]=++sequence;j["time"]=Now();auto text=j.dump(-1,' ',true,Json::error_handler_t::replace)+"\n";DWORD written{};
 if(!WriteFile(output,text.data(),DWORD(text.size()),&written,nullptr)||written!=text.size())limited=true;bytes+=written;
 }catch(...){limited=true;}}
struct Text{char* p{};~Text(){if(p)env->Deallocate(reinterpret_cast<unsigned char*>(p));}};
void Class(jclass klass,const char* kind){
 jlong tag{};if(env->GetTag(klass,&tag)!=JVMTI_ERROR_NONE)return;
 // Serialize tag assignment with other class callbacks, without holding the file lock.
 static std::mutex tags;{std::lock_guard guard(tags);if(env->GetTag(klass,&tag)!=JVMTI_ERROR_NONE)return;if(tag)return;tag=nextTag++;if(env->SetTag(klass,tag)!=JVMTI_ERROR_NONE)return;}
 Text name; jint status{};
 if(env->GetClassSignature(klass,&name.p,nullptr)!=JVMTI_ERROR_NONE||!name.p)return;
 env->GetClassStatus(klass,&status);
 Record({{"kind",kind},{"tag",tag},{"signature",std::string(name.p).substr(0,4096)},{"status",status}});
}
void JNICALL ClassBytes(jvmtiEnv*,JNIEnv*,jclass,jobject,const char*,jobject,jint length,const unsigned char* data,jint*,unsigned char**){
 static std::mutex analysis;static size_t total=0,count=0;static bool limitRecorded=false;
 std::lock_guard guard(analysis);
 if(length<=0||!data)return;
 if(++count>100000||length>1024*1024){if(!limitRecorded){limitRecorded=true;Record({{"kind","code_limit"}});}return;}
 // A prefilter only selects complete classes for the typed parser; text alone never emits a finding.
 const std::string_view input(reinterpret_cast<const char*>(data),size_t(length));
 if(input.find("net/minecraft/")==std::string_view::npos)return;
 if(size_t(length)>64*1024*1024-total){if(!limitRecorded){limitRecorded=true;Record({{"kind","code_limit"}});}return;}
 total+=size_t(length);
 auto review=observer::ReviewClass(std::string_view(reinterpret_cast<const char*>(data),size_t(length)));
 if(review.limited)Record({{"kind","code_unavailable"}});
 if(review.attack||review.rotation)Record({{"kind","class_code_review"},{"class",review.name},{"attack",review.attack},{"rotation",review.rotation}});
}
void JNICALL Prepared(jvmtiEnv*,JNIEnv*,jthread,jclass klass){try{Class(klass,"class_prepared");}catch(...){}}
void JNICALL Freed(jvmtiEnv*,jlong tag){Record({{"kind","class_object_freed"},{"tag",tag}});}
void JNICALL Bound(jvmtiEnv*,JNIEnv* jni,jthread,jmethodID method,void* address,void**){try{
 Text name,signature; jclass owner{};
 if(env->GetMethodName(method,&name.p,&signature.p,nullptr)!=JVMTI_ERROR_NONE||!name.p||!signature.p)return;
 struct Local {JNIEnv* jni;jclass& value;~Local(){if(value)jni->DeleteLocalRef(value);}} local{jni,owner};
 Text type;if(env->GetMethodDeclaringClass(method,&owner)!=JVMTI_ERROR_NONE||env->GetClassSignature(owner,&type.p,nullptr)!=JVMTI_ERROR_NONE||!type.p)return;
 Record({{"kind","native_binding"},{"owner",std::string(type.p).substr(0,4096)},{"name",std::string(name.p).substr(0,512)},{"descriptor",std::string(signature.p).substr(0,4096)},{"address",reinterpret_cast<uintptr_t>(address)}});
 }catch(...){}}
void JNICALL Initialized(jvmtiEnv*,JNIEnv* jni,jthread){
 jint count{};jclass* classes{};auto error=env->GetLoadedClasses(&count,&classes);int recorded=0;
 if(error==JVMTI_ERROR_NONE&&count>=0&&count<=100000){for(jint i=0;i<count;++i){try{Class(classes[i],"class_baseline");++recorded;}catch(...){}jni->DeleteLocalRef(classes[i]);}}
 if(classes)env->Deallocate(reinterpret_cast<unsigned char*>(classes));
 Record({{"kind","baseline_complete"},{"enumerated",recorded},{"error",int(error)}});
}
void JNICALL Died(jvmtiEnv*,JNIEnv*){Record({{"kind","vm_death"}});std::lock_guard guard(lock);if(output!=INVALID_HANDLE_VALUE){FlushFileBuffers(output);CloseHandle(output);output=INVALID_HANDLE_VALUE;}}
}
extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm,char*,void*){
 try {
 if(vm->GetEnv(reinterpret_cast<void**>(&env),JVMTI_VERSION_1_2)!=JNI_OK)return JNI_ERR;
 wchar_t temp[32768]{};auto n=GetTempPathW(32768,temp);if(!n||n>=32768)return JNI_ERR;
 std::wstring dir=std::wstring(temp)+L"RootJvmObserver";CreateDirectoryW(dir.c_str(),nullptr);
 FILETIME c{},e{},k{},u{};if(!GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u))return JNI_ERR;birth=(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;
 auto path=dir+L"\\session-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(birth)+L".jsonl";
 output=CreateFileW(path.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);if(output==INVALID_HANDLE_VALUE)return JNI_ERR;
 Record({{"kind","header"},{"schema",1},{"pid",GetCurrentProcessId()},{"birth",birth}});
 jvmtiCapabilities wanted{};wanted.can_tag_objects=1;wanted.can_generate_all_class_hook_events=1;wanted.can_generate_object_free_events=1;wanted.can_generate_native_method_bind_events=1;
 auto status=env->AddCapabilities(&wanted);jvmtiCapabilities actual{},potential{};env->GetCapabilities(&actual);env->GetPotentialCapabilities(&potential);
 Record({{"kind","capabilities"},{"scope","Root observer environment only"},{"error",int(status)},
 {"tag_objects",bool(actual.can_tag_objects)},{"object_free",bool(actual.can_generate_object_free_events)},{"native_binding",bool(actual.can_generate_native_method_bind_events)},
 {"redefine",bool(actual.can_redefine_classes)},{"retransform",bool(actual.can_retransform_classes)},
 {"potential_redefine",bool(potential.can_redefine_classes)},{"potential_retransform",bool(potential.can_retransform_classes)}});
 jvmtiEventCallbacks cb{};cb.VMInit=Initialized;cb.VMDeath=Died;cb.ClassPrepare=Prepared;cb.ObjectFree=Freed;cb.NativeMethodBind=Bound;cb.ClassFileLoadHook=ClassBytes;
 auto callbackStatus=env->SetEventCallbacks(&cb,sizeof(cb));Record({{"kind","callback_setup"},{"error",int(callbackStatus)}});
 for(auto event:{JVMTI_EVENT_CLASS_FILE_LOAD_HOOK,JVMTI_EVENT_VM_INIT,JVMTI_EVENT_VM_DEATH,JVMTI_EVENT_CLASS_PREPARE,JVMTI_EVENT_OBJECT_FREE,JVMTI_EVENT_NATIVE_METHOD_BIND}){
 auto error=env->SetEventNotificationMode(JVMTI_ENABLE,event,nullptr);Record({{"kind","event_setup"},{"event",int(event)},{"error",int(error)}});}
 return JNI_OK;
 }catch(...){return JNI_ERR;}
}
extern "C" JNIEXPORT void JNICALL Agent_OnUnload(JavaVM*){std::lock_guard guard(lock);if(output!=INVALID_HANDLE_VALUE){FlushFileBuffers(output);CloseHandle(output);output=INVALID_HANDLE_VALUE;}}
