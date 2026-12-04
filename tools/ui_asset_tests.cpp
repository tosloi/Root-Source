#include "protection/UiText.hpp"
#include "UiAssetManifest.hpp"
#include <Windows.h>
#include <bcrypt.h>
#include <cstdio>
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
int main() {
#ifdef ROOT_USE_VMP
    if(!protection::Initialize() || !protection::Healthy())return 2;
    struct Shutdown {~Shutdown(){protection::Shutdown();}} shutdown;
#endif
    unsigned passed=0;
    for(const auto& expected:UiAssetExpectations) {
        auto text=protection::UiText(expected.id);
        std::array<unsigned char,32> hash{};
        BCRYPT_ALG_HANDLE algorithm{};
        if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return 3;
        const auto status=BCryptHash(algorithm,nullptr,0,reinterpret_cast<PUCHAR>(text.data()),ULONG(text.size()),hash.data(),ULONG(hash.size()));
        BCryptCloseAlgorithmProvider(algorithm,0);
        if(status<0 || text.size()!=expected.size || hash!=expected.hash) {
            std::fprintf(stderr,"UI asset byte identity failed for ID %d\n",expected.id);return 4;
        }
        ++passed;
    }
    if(!protection::UiText(-1).empty())return 5;
    ++passed;
#ifdef ROOT_USE_VMP
    if(!protection::VerifyNow() || !protection::Healthy())return 6;
#endif
    std::printf("PASS %u exact UI asset and unknown-ID checks\n",passed);
}
