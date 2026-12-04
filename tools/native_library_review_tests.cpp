#include "scanner/NativeLibraryReview.hpp"
#include <filesystem>
#include <iostream>
#include <stdexcept>
int main(){try{
 unsigned checks=0;auto expect=[&](bool ok,const char* reason){++checks;if(!ok)throw std::runtime_error(reason);};
 using namespace scanner;
 NativeLibraryFacts positive{true,true,true,true,FileSignatureState::Unsigned,true,false,false};
 expect(NeedsNativeLibraryReview(positive),"complete unrelated unsigned non-JNI image is a provenance review");
 for(auto field:{&NativeLibraryFacts::completeInventory,&NativeLibraryFacts::completeDependencies,&NativeLibraryFacts::declaredDll,&NativeLibraryFacts::stableIdentity}){
  auto negative=positive;negative.*field=false;expect(!NeedsNativeLibraryReview(negative),"unavailable evidence is not absence");
 }
 for(auto field:{&NativeLibraryFacts::verifiedExpectedOrigin,&NativeLibraryFacts::importedByOtherImage}){
  auto negative=positive;negative.*field=true;expect(!NeedsNativeLibraryReview(negative),"verified expected provenance or image dependency is not unattributed");
 }
 for(auto state:{FileSignatureState::Signed,FileSignatureState::Invalid,FileSignatureState::Unavailable}){
  auto negative=positive;negative.signature=state;expect(NeedsNativeLibraryReview(negative),"signature alone does not establish an expected relationship");
 }
 auto javaDeclared=positive;javaDeclared.declaredJavaEntry=true;expect(NeedsNativeLibraryReview(javaDeclared),"JNI exports alone are not trust");
 auto missingExports=positive;missingExports.completeExports=false;expect(NeedsNativeLibraryReview(missingExports),"unknown exports do not grant trust");
 wchar_t own[32768]{};expect(GetModuleFileNameW(nullptr,own,32768)>0,"owned test path");const auto root=std::filesystem::path(own).parent_path();
 // The fixture reviews itself. Warm the verifier before taking its inventory:
 // WinTrust legitimately loads crypto providers into the calling process.
 expect(ReviewExecutableSignature((root/L"DllIdentityFixture.dll").wstring())==FileSignatureState::Unsigned,"owned unsigned signature control");
 struct Libraries{std::vector<HMODULE> values;~Libraries(){for(auto h:values)FreeLibrary(h);}}loaded;
 for(const auto* name:{L"DllIdentityFixture.dll",L"NativeReviewParent.dll",L"NativeReviewJni.dll"}){
  auto h=LoadLibraryW((root/name).c_str());expect(h!=nullptr,"owned no-op image loaded");loaded.values.push_back(h);
 }
 ScanSummary summary;std::atomic<bool> cancel=false;
 // Prime both embedded/catalog trust-provider paths. The first self-review
 // can legitimately discover newly loaded verifier dependencies and discard.
 ReviewUnattributedNativeLibraries(GetCurrentProcess(),GetCurrentProcessId(),summary,cancel);summary={};
 ReviewUnattributedNativeLibraries(GetCurrentProcess(),GetCurrentProcessId(),summary,cancel);
 bool simple=false,parent=false,dependency=false,jni=false;
 expect(summary.detections.empty(),"missing import attribution alone is not a finding");
#ifdef ROOT_TECHNICAL_REPORT
 for(const auto& d:summary.technicalObservations){
  expect(d.severity==Severity::Warning&&d.evidence.find("not proof")!=std::string::npos,"qualified provenance, not cheating verdict");
  simple|=d.sourceFile.ends_with("DllIdentityFixture.dll");parent|=d.sourceFile.ends_with("NativeReviewParent.dll");dependency|=d.sourceFile.ends_with("NativeReviewDependency.dll");jni|=d.sourceFile.ends_with("NativeReviewJni.dll");
 }
 if(!simple||!parent)for(const auto& note:summary.notes)std::cerr<<note<<'\n';
 expect(simple&&parent,"unattributed no-op and native plugin root recorded");expect(!dependency,"ordinary imported dependency not reviewed as a root");expect(jni,"declared JNI library still receives qualified provenance review");
#else
 expect(!summary.notes.empty(),"provenance context retained without findings");
#endif
 summary={};cancel=true;ReviewUnattributedNativeLibraries(GetCurrentProcess(),GetCurrentProcessId(),summary,cancel);expect(summary.detections.empty(),"cancelled review does not report");
 std::cout<<"PASS "<<checks<<" native library provenance, complete-evidence, signature, actual no-op/plugin/dependency/JNI and cancellation controls\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
