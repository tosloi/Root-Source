#pragma once
#include "scanner/MemoryScanner.hpp"
#include <string_view>
namespace scanner {
// Identity supplied by the user; exact archive bytes, not a filename rule.
inline bool IsSuppliedDoomsdayArchive(std::string_view hash) {
    return hash=="bdcb9bd162125d9831878e8494046dfc9411a7625e4ca1772ba91b0f87aaae09" ||
           hash=="BDCB9BD162125D9831878E8494046DFC9411A7625E4CA1772BA91B0F87AAAE09";
}
inline bool RetainKnownClientMemoryObservation(Detection& d) {
    if(!d.sourceFile.empty()||d.message!="doomsdayclient"||!d.address)return false;
    d.message="Doomsday-related memory marker (review)";
    d.severity=Severity::Suspicious;
    d.evidence="The selected process contains the text 'doomsdayclient' at the recorded address. "
        "This is a client-related text observation, not a verified loaded class, archive identity or proof of successful injection. "
        "A reference, configuration or retained text can also contain this marker; corroboration is required.";
    return true;
}
}
