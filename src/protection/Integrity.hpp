#pragma once
#include <string>
namespace protection {
inline constexpr unsigned DebuggerFailure = 11;
// A failure invalidates this process lifetime; it is never a cheating verdict.
bool Initialize();
bool VerifyNow();
bool Healthy();
unsigned FailureCode();
std::wstring FailureMessage();
void Shutdown();
bool HardenProcess();
}
