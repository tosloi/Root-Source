#pragma once
#include "protection/ProtectedString.hpp"
#include <array>
#include <string_view>
namespace scanner {
struct KnownAimingCode {std::string_view name;size_t bytes;std::string_view sha256;};
// Exact complete class identity; names and resource paths alone never match.
inline const std::array<KnownAimingCode,10> KnownAimingCodes{{
{ROOT_CSTR("anticope_meteor-rejects AimAssist"),10329,ROOT_CSTR("5815633802ebd7ad4369d0c409cacacc904d7626aa4f82606fa689164c7aab41")},
{ROOT_CSTR("coltonk9043_Aoba-Client Aimbot"),15258,ROOT_CSTR("b2253de8a947e2c959f92249c01a5fd5371b8a550d47761c66254b7ce338cc14")},
{ROOT_CSTR("coltonk9043_Aoba-Client BowAimbot"),14159,ROOT_CSTR("a0664f37f84cf02e7dc7314c2672323e36a3ea0a4ea97bec14606b43ee6e74db")},
{ROOT_CSTR("etianl_Trouser-Streak AimBot"),10356,ROOT_CSTR("bd4307f65a0880fceedfa8062d7ebf9d03d1879f66faeeebce5cdf5c027a5050")},
{ROOT_CSTR("fr1kin_ForgeHax Aimbot"),17966,ROOT_CSTR("e528929c6e3b890bd3af5f76e713b5362884c8d8c65bd575a70d4ecd4a7b55bc")},
{ROOT_CSTR("Pan4ur_ThunderHack-Recode AimBot"),18400,ROOT_CSTR("ca23767330afdfee859e073cdefeaf21752d26ac6169791ae2e61a32eb86879f")},
{ROOT_CSTR("SkidderMC_FDPClient ProjectileAimbot"),28998,ROOT_CSTR("f95c91dc52f3017f9331c17253f79d77e009374b0d5aa555c4d0719c71547d55")},
{ROOT_CSTR("SkidderMC_FDPClient Aimbot"),34933,ROOT_CSTR("bf24bb13c4e5b22142d1c27ffccd326bf1bb02a3f537a5aba8e7e27efef896af")},
{ROOT_CSTR("Wurst-Imperium_Wurst-MCX2 AimAssistHack"),14138,ROOT_CSTR("e844c8c980365df96aadf0e51fb5b97458df003296bccc11f640c82ef99c326d")},
{ROOT_CSTR("Wurst-Imperium_Wurst-MCX2 BowAimbotHack"),10892,ROOT_CSTR("a4bdafc370e6a8a30a23abe09b0058e34d593ed6e473ccce1af5ad52ec8f2bfb")},
}};
inline bool KnownAimingCandidateSize(size_t bytes){for(const auto& r:KnownAimingCodes)if(r.bytes==bytes)return true;return false;}
inline const KnownAimingCode* FindKnownAimingCode(size_t bytes,std::string_view hash){for(const auto& r:KnownAimingCodes)if(r.bytes==bytes&&r.sha256==hash)return &r;return nullptr;}
}
