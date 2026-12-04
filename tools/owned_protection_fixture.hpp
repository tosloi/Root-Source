#pragma once
#include <stdexcept>
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#include "protection/ProtectedString.hpp"
#endif
struct OwnedProtectionFixture {
 OwnedProtectionFixture(){
#ifdef ROOT_USE_VMP
  if(!protection::Initialize()||!protection::Healthy()||ROOT_STRING("Root string ownership fixture").size()!=29)throw std::runtime_error("Owned fixture initial integrity failed");
#endif
 }
 ~OwnedProtectionFixture(){
#ifdef ROOT_USE_VMP
  protection::Shutdown();
#endif
 }
 void Verify(){
#ifdef ROOT_USE_VMP
  if(!protection::VerifyNow()||!protection::Healthy())throw std::runtime_error("Owned fixture final integrity failed");
#endif
 }
};
