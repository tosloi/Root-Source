#include "scanner/CapturedHookReview.hpp"
#include "scanner/CapturedHookEvidence.hpp"
#include "scanner/CapturedHookHistory.hpp"
#include "protection/ProtectedString.hpp"
#include <exception>
namespace scanner {
void ReviewCapturedHookComponent(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel){
 if(cancel.load())return;
 try{auto e=captured_hook::Inspect(process,cancel);const bool found=captured_hook::CompleteEvidence(e);
  summary.activity.push_back({"native_hook_component",e.limited?"limited":"observed",found?size_t(1):size_t(0)});
  if(!found){ReviewCapturedHookHistory(process,summary,cancel);return;}
  Detection d;d.message=ROOT_STRING("Corroborated native hook component (review)");d.severity=Severity::Suspicious;d.baseAddress=e.allocation;d.address=e.allocation;d.hits=1;
  d.evidence="Four distinct graphics entry points lead through matching private callback bridges into one unlisted private allocation. The zeroed header and recovered export directory identify the captured mc_hooks.dll / __i2i_ctx component. Entry bytes, bridges and export anchors were repeated. This identifies a native component, not its provenance, full behavior or a cheating verdict.";
  summary.detections.push_back(std::move(d));
 }catch(const std::exception&){summary.activity.push_back({"native_hook_component","unavailable",0});}
}
}
