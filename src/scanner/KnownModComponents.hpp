#pragma once
#include "protection/ProtectedString.hpp"
#include <array>
#include <string_view>
#include <cstddef>
namespace scanner {
struct KnownModComponent {size_t bytes;std::string_view sha256;};
struct KnownModComponentCohort {std::string_view name;std::array<KnownModComponent,3> components;};
inline const std::array<KnownModComponentCohort,13> KnownModComponentCohorts{{
{ROOT_CSTR("BleachHack"),{{{4117,ROOT_CSTR("27c62362fe752078b07bad082b75ee811d48a7a976595839a73fc59f889c57bc")},{19526,ROOT_CSTR("a43b1d0123c05c801c806a76e156f6c5e65179b8095510078326349aa482253e")},{9993,ROOT_CSTR("6b89456310cee362863f8811cafe7fa5a2515ebede60d95fd8e42824aecc80d8")}}}},
{ROOT_CSTR("ThunderHack Recode"),{{{18400,ROOT_CSTR("ca23767330afdfee859e073cdefeaf21752d26ac6169791ae2e61a32eb86879f")},{70870,ROOT_CSTR("f44443a4b9d0810d6b1d42084298189ca1859a28593811ad936bfdedb5f66fc1")},{4803,ROOT_CSTR("36133210181fd1721f3a09c7d524bbcbb2b7510ded5561c31ad8ded2ddd61623")}}}},
{ROOT_CSTR("Aoba"),{{{15258,ROOT_CSTR("b2253de8a947e2c959f92249c01a5fd5371b8a550d47761c66254b7ce338cc14")},{26361,ROOT_CSTR("4722d35bd14c66373cd3ad68c20bf78c8f3bf06de2523a8185949726640de623")},{4237,ROOT_CSTR("ced3c74bf19e3e27a5f4405b2c2376f049e70e9b415644527fcf39437b8718c2")}}}},
{ROOT_CSTR("KiwiClient"),{{{2904,ROOT_CSTR("e3be46522616f34b4ad6cdef849f94bc360c13b658b9ca690f86a6b9c451d12b")},{2293,ROOT_CSTR("f43b91d4f38b4a87a12cab1fce5350d5e8fcce94d0e2cfca9b4bffa54f800b12")},{7731,ROOT_CSTR("a4a6176c0fedbff4d199612cd0d719b78dc459ec98146abbc34ca1d79c144acd")}}}},
{ROOT_CSTR("3arthh4ck"),{{{4814,ROOT_CSTR("0768fb2d9bd58856ee60329298ad61ee7e605438f4deaefc8d79e97b8be4a69e")},{64338,ROOT_CSTR("798ff429752f6d1c8a5a928dd5305c662a5ac60dfdf40d5fd5d30f592b51a94f")},{2741,ROOT_CSTR("3f0870a1d9186f0093515936cd98de723ba4d1dc14f95e1d7963f0d536b508d3")}}}},
{ROOT_CSTR("Lambda"),{{{11759,ROOT_CSTR("6fff1c4022551531927abe3dd3ccf43d5db2d088badb1f0cfdd2dc074c4bbda1")},{56702,ROOT_CSTR("1662019c24ccfc8dab2fe9c6f33476cc0190288facf9345c3589b16f29c3ad8a")},{25405,ROOT_CSTR("f45e97137754a09b5cf5a4bcef63b206f8302800092f7c6be5694983e519fe36")}}}},
{ROOT_CSTR("ForgeHax"),{{{869,ROOT_CSTR("5a4371166c455c96e95b3f7ca3b1a9f0f04a2506a7ca0525535163e1deee5066")},{17966,ROOT_CSTR("e528929c6e3b890bd3af5f76e713b5362884c8d8c65bd575a70d4ecd4a7b55bc")},{6328,ROOT_CSTR("c3989ec4e8956c5b18ed4f18c128aa70e8e5c56e550f0560acda15d5646340ae")}}}},
{ROOT_CSTR("FDPClient"),{{{34933,ROOT_CSTR("bf24bb13c4e5b22142d1c27ffccd326bf1bb02a3f537a5aba8e7e27efef896af")},{24526,ROOT_CSTR("13d87668206bc8abeae8524ee63ec42507912370600396118b157c7441a29ab8")},{12850,ROOT_CSTR("bfd6107e122c9ce877f5279f9c08c191949cd23bce51ae0ae799d0eb2c8007e4")}}}},
{ROOT_CSTR("Meteor Rejects"),{{{10329,ROOT_CSTR("5815633802ebd7ad4369d0c409cacacc904d7626aa4f82606fa689164c7aab41")},{5279,ROOT_CSTR("0ffc9a57bac74c178782293e1655a816e378bc5fe4c32ba8791f45c89a1bfb29")},{9526,ROOT_CSTR("f03c28505fe339fe602a77c208ce3d564bdb7b7ad33ed70ff1a24af56a63cdae")}}}},
{ROOT_CSTR("Trouser Streak"),{{{10356,ROOT_CSTR("bd4307f65a0880fceedfa8062d7ebf9d03d1879f66faeeebce5cdf5c027a5050")},{24143,ROOT_CSTR("0b649849d27db918774155742daca9a1adc73fc5dc112175cabf434b09b38960")},{33928,ROOT_CSTR("4a99f5848027cc4630aa67b37945fec0104be1fe8bec768ad08c2450fb5a713f")}}}},
{ROOT_CSTR("Wurst"),{{{14138,ROOT_CSTR("e844c8c980365df96aadf0e51fb5b97458df003296bccc11f640c82ef99c326d")},{18646,ROOT_CSTR("7792959ecadad283c5e14af28553242471863f4c7e045443cdb2ed8c87f4ccc5")},{9129,ROOT_CSTR("cf7cf38e7e9cfd782a0871235b2e9d73bb20d405ff5c31d33f67477fa85ce0c2")}}}},
{ROOT_CSTR("67Client"),{{{3478,ROOT_CSTR("8f405f86535139727462c93d5b729d1d34b703306e7eeb4f5ec89c431a39fe97")},{10976,ROOT_CSTR("34fcd3233c3ab7a62a5cb07f5aef53aa9cf9419a2123355727672a120f097829")},{4773,ROOT_CSTR("3fd8c8fc1e0119a58f0e6c3a6a69ed811bcdf58ec3938cb105fdc3f883608fa0")}}}},
{ROOT_CSTR("Selene"),{{{7114,ROOT_CSTR("858eda36c643447e764976939f0114518a16fb915b4294f29fb7b00254c6b84c")},{12500,ROOT_CSTR("8850058a017a68d33b5723f99ec06c2e3ddb4d6ed50428756307ca2a53c09c52")},{11817,ROOT_CSTR("6ea2d6a388a9addf4f0590a10c3ee5318a39339e7f3c518495fc65f28d97bf0b")}}}},
}};
struct KnownModComponentReview {
 std::array<unsigned,KnownModComponentCohorts.size()> matched{};
 static bool CandidateSize(size_t bytes){for(const auto& r:KnownModComponentCohorts)for(const auto& c:r.components)if(c.bytes==bytes)return true;return false;}
 void Observe(size_t bytes,std::string_view hash){for(size_t i=0;i<KnownModComponentCohorts.size();++i)for(size_t n=0;n<3;++n){const auto& c=KnownModComponentCohorts[i].components[n];if(bytes==c.bytes&&hash==c.sha256)matched[i]|=1u<<n;}}
 bool Complete(size_t index)const{return index<matched.size()&&matched[index]==7;}
};
}
