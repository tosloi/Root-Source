#pragma once
#ifndef ROOT_TECHNICAL_REPORT
#error Technical export is unavailable in public builds.
#endif
#include "scanner/MemoryScanner.hpp"
#include "json.hpp"
#include <sstream>
namespace report {
inline nlohmann::json TechnicalAddress(uintptr_t value){
 if(!value)return nullptr;std::ostringstream text;text<<"0x"<<std::hex<<std::uppercase<<value;return text.str();
}
inline nlohmann::json TechnicalFindingData(const scanner::Detection& d,size_t id,bool context){
 using Json=nlohmann::json;
 Json addresses=Json::array(),matches=Json::array();
 for(auto a:d.hitAddresses)addresses.push_back(TechnicalAddress(a));
 for(const auto& m:d.memoryMatches)matches.push_back({{"address",TechnicalAddress(m.address)},{"matched_pattern_case_folded",m.pattern},{"matched_byte_length",m.matchedBytes},{"captured_bytes_hex",m.bytesHex}});
 return {{"record_id",id},{"disposition",context?"informational observation filtered from normal findings":"reported finding; interpretation still requires review"},
  {"raw_message",d.message},{"timestamp",d.timestamp},{"severity",d.severity==scanner::Severity::Detect?"detection":d.severity==scanner::Severity::Warning?"warning":"suspicious"},
  {"address",TechnicalAddress(d.address)},{"base_address",TechnicalAddress(d.baseAddress)},{"hit_count",d.hits},{"hit_addresses",addresses},
  {"memory_matches",matches},{"raw_evidence",d.evidence},{"source_file",d.sourceFile},{"sha256",d.fileHash},
  {"rule_id",d.ruleId},{"rule_source",d.ruleSource},{"rule_version",d.ruleVersion},{"signature_state",d.signatureState},
  {"publisher",d.publisher},{"issuer",d.issuer},{"scope",d.evidenceScope}};
}
}
