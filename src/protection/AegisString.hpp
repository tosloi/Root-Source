#pragma once
// Reviewed string-only adaptation of the user-supplied aegis_protection.hpp.
// Key derivation follows Aegis gen_key. No process/VM detection, header erasure,
// remote memory modification, cleanup, network or termination functionality.
#include <array>
#include <cstdint>
#include <string>
namespace protection::aegis {
constexpr unsigned char Key(uint64_t seed,size_t index) noexcept {
 auto value=seed^(index*0x5bd1e995ULL);value=(value^(value>>15))*0x27d4eb2dULL;
 return static_cast<unsigned char>((value^(value>>15))&255);
}
template<size_t N,uint64_t Seed> struct Literal {
 std::array<unsigned char,N> encrypted{};
 consteval Literal(const char(&text)[N]) {for(size_t i=0;i<N;++i)encrypted[i]=static_cast<unsigned char>(text[i])^Key(Seed,i);}
 __declspec(noinline) std::string Copy() const {
  char plain[N]{};const volatile unsigned char* stored=encrypted.data();
  struct Wipe {char* data;~Wipe(){volatile char* p=data;for(size_t i=0;i<N;++i)p[i]=0;}} wipe{plain};
  for(size_t i=0;i<N;++i)plain[i]=static_cast<char>(stored[i]^Key(Seed,i));
  return std::string(plain,N-1);
 }
};
}
#define ROOT_AEGIS_STRING(text) ([](){constexpr static ::protection::aegis::Literal<sizeof(text), (0x517cc1b727220a95ULL ^ (__LINE__ * 0x27d4eb2dULL) ^ __COUNTER__)> value(text);return value.Copy();}())
