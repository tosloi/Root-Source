#include "gui/WebApp.hpp"
#include "protection/Integrity.hpp"
#include <cstring>
#include "report/LocationHandler.hpp"
#include <Windows.h>
#include <bcrypt.h>
#include "protection/UiText.hpp"
#include "UiAssetManifest.hpp"
namespace {
bool VerifyBundledUi(){
 for(const auto& expected:UiAssetExpectations){
  const auto text=protection::UiText(expected.id);std::array<unsigned char,32> hash{};BCRYPT_ALG_HANDLE algorithm{};
  if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return false;
  const auto status=BCryptHash(algorithm,nullptr,0,reinterpret_cast<PUCHAR>(const_cast<char*>(text.data())),ULONG(text.size()),hash.data(),ULONG(hash.size()));
  BCryptCloseAlgorithmProvider(algorithm,0);if(status<0||text.size()!=expected.size||hash!=expected.hash)return false;
 }
 return protection::UiText(-1).empty();
}
}
int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR command, int) {
    const bool verifyUi=command&&std::strcmp(command,"--verify-ui-assets")==0;
    const bool diagnose=command&&std::strcmp(command,"--diagnose-integrity")==0;
    const bool verifyOnly=verifyUi||diagnose||(command&&std::strcmp(command,"--verify-integrity")==0);
    protection::HardenProcess();
    if(!protection::Initialize()){
        if(!verifyOnly)MessageBoxW(nullptr,protection::FailureMessage().c_str(),
            protection::FailureCode()==protection::DebuggerFailure?L"Root debugger check":L"Root integrity check",MB_OK|MB_ICONERROR);
        const int failure=diagnose?10+int(protection::FailureCode()):2;
        protection::Shutdown();return failure;
    }
    struct Lifetime {~Lifetime(){protection::Shutdown();}} lifetime;
    if(verifyUi)return VerifyBundledUi()&&protection::VerifyNow()?0:7;
    if(verifyOnly)return 0;
    if(report::HandleLocationCommandLine())return 0;
    gui::WebApp app;
    if (!app.Initialize(instance)) {
        app.Shutdown();
        return 1;
    }
    const int result=app.Run();app.Shutdown();return result;
}
