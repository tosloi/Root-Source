#pragma once
#include "protection/ProtectedString.hpp"
#include <array>
#include <string_view>
namespace scanner {
struct KnownModArchive {std::string_view sha256,name,release;bool supplied=false;};
// Exact archive identity. Names, metadata, package text, API use and filenames
// do not select these entries. Provenance: docs/KNOWN-MOD-ARCHIVES.json.
inline const std::array<KnownModArchive,15> KnownModArchives{{
    {ROOT_CSTR("970b2b2626b49e3abcb2dee1c98d9a1e62a9532dc4a4e3778d99bd102d7dbb4d"), ROOT_CSTR("NeneClient"), ROOT_CSTR("3.0.14 (supplied nested sample)"), true},
    {ROOT_CSTR("64ae4dc18d3ff543bac7bb4eea180e2bcd438fd2cb573905d1fe3ad40bc6e6e9"), ROOT_CSTR("67Client"), ROOT_CSTR("1.6.2"), true},
    {ROOT_CSTR("002b97c403fead3db54409d7fe156b87e58f24a810ebd53285ed373fed6505b6"), ROOT_CSTR("Selene"), ROOT_CSTR("1.0"), true},
    {ROOT_CSTR("d1b46d449915ecdb5d41c0bbb18714ba1facb495d7de0459d8f7487121a67fe6"), ROOT_CSTR("BleachHack"), ROOT_CSTR("1.2.6")},
    {ROOT_CSTR("027e6416484838a69da359714ba6e99ade5c06153cc4e5b55901ce7fa20c6e11"), ROOT_CSTR("ThunderHack Recode"), ROOT_CSTR("latest")},
    {ROOT_CSTR("4865675435b6435fc9a6b59becaee7ac4caf0a5daff4b3376e300b31fe078e54"), ROOT_CSTR("Aoba"), ROOT_CSTR("build-26.3-10102026")},
    {ROOT_CSTR("1a0e835e1842ba27e887f6b5816981d1bd2cdda21bf96b806115bae78085acf1"), ROOT_CSTR("KiwiClient"), ROOT_CSTR("8.15.53")},
    {ROOT_CSTR("4dc4aa60efa151dbe57af74a1d6e5a913d4aaadf9ea2079558b2b99619b42220"), ROOT_CSTR("3arthh4ck"), ROOT_CSTR("1.8.5")},
    {ROOT_CSTR("57f61ebecbb34a88f9bed18f4436cb11a96c99aa36c18e5add04b4399cb7328a"), ROOT_CSTR("Lambda"), ROOT_CSTR("0.1.0+1.21.11")},
    {ROOT_CSTR("969492419683e8d68971cfe20b19d6b05055416df772f1a619931fdae0728cfa"), ROOT_CSTR("ForgeHax"), ROOT_CSTR("2.9.0")},
    {ROOT_CSTR("c5039ce1e3c7d4545dba2683324c48e2168ac8be925e729def0755b55e630a4c"), ROOT_CSTR("FDPClient"), ROOT_CSTR("b17")},
    {ROOT_CSTR("7aa5e6c22664eeea6f2927727c82c67206c29495eebbb2e3c29e8c134278d94f"), ROOT_CSTR("Meteor Rejects"), ROOT_CSTR("latest-1.21.11")},
    {ROOT_CSTR("25f18e82b809b224a959df94277d3de216c853586cb9e981121811979b992775"), ROOT_CSTR("Trouser Streak"), ROOT_CSTR("v1.6.9")},
    {ROOT_CSTR("3615d6316d47f27026d81e686ecd38bd6b7a375bd41fd65bb06769e3801a8aa3"), ROOT_CSTR("TrollHack"), ROOT_CSTR("1.3.1")},
    {ROOT_CSTR("454868f5356ce8b9b2a2a07db99292d0af4fc1be1bc2e52f6228e33d5dd29d10"), ROOT_CSTR("Wurst"), ROOT_CSTR("v7.56.1")}
}};
inline const KnownModArchive* FindKnownModArchive(std::string_view hash){
 if(hash.size()!=64)return nullptr;std::array<char,64> canonical{};
 for(size_t i=0;i<hash.size();++i){char c=hash[i];if(c>='A'&&c<='F')c+=32;if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return nullptr;canonical[i]=c;}
 for(const auto& item:KnownModArchives)if(item.sha256==std::string_view(canonical.data(),canonical.size()))return &item;
 return nullptr;
}
}
