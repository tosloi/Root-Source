#ifndef ROOT_TECHNICAL_REPORT
#error This implementation is only for the explicitly unprotected test build.
#endif
#include "protection/Integrity.hpp"
namespace protection {
bool Initialize(){return true;}
bool VerifyNow(){return true;}
bool Healthy(){return true;}
unsigned FailureCode(){return 0;}
std::wstring FailureMessage(){return {};}
void Shutdown(){}
bool HardenProcess(){return true;}
}
