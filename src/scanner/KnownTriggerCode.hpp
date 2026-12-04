#pragma once
#include "protection/ProtectedString.hpp"
#include <array>
#include <string_view>
namespace scanner {
struct KnownTriggerCode {std::string_view name;size_t bytes;std::string_view sha256;};
inline const std::array<KnownTriggerCode,4> KnownTriggerCodes{{
{ROOT_CSTR("coltonk9043_Aoba-Client TriggerBot"),11842,ROOT_CSTR("a24b2eeca21ce39b47085204cd0ed199d0d9bfad5a7910b6355a907dc95aaacb")},
{ROOT_CSTR("Pan4ur_ThunderHack-Recode TriggerBot"),6516,ROOT_CSTR("ae10e23bb9fe55832abedbd4f99240627d175932ebbc1e2779bdbd5269903d2f")},
{ROOT_CSTR("TangyKiwi_KiwiClient TriggerBot"),2293,ROOT_CSTR("f43b91d4f38b4a87a12cab1fce5350d5e8fcce94d0e2cfca9b4bffa54f800b12")},
{ROOT_CSTR("Wurst-Imperium_Wurst-MCX2 TriggerBotHack"),8765,ROOT_CSTR("f968cb91492cd978dc75a5b03478eb56007d796468c29de1e5fbe31934255e6d")},
}};
inline bool KnownTriggerCandidateSize(size_t bytes){for(const auto& r:KnownTriggerCodes)if(r.bytes==bytes)return true;return false;}
inline const KnownTriggerCode* FindKnownTriggerCode(size_t bytes,std::string_view hash){for(const auto& r:KnownTriggerCodes)if(r.bytes==bytes&&r.sha256==hash)return &r;return nullptr;}
}
