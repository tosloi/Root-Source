#include "scanner/ExecutionReview.hpp"
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>
#include <sstream>
#include <algorithm>
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")
namespace scanner {
namespace {
std::string Utf8(const std::wstring& value) {
    int n=WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0,nullptr,nullptr);
    if(n<=0)return {};
    std::string out(n,'\0');WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),n,nullptr,nullptr);return out;
}
std::string CertificateName(PCCERT_CONTEXT certificate,DWORD flags=0) {
    DWORD n=CertGetNameStringW(certificate,CERT_NAME_SIMPLE_DISPLAY_TYPE,flags,nullptr,nullptr,0);
    if(n<2||n>8192)return {};
    std::wstring value(n,L'\0');CertGetNameStringW(certificate,CERT_NAME_SIMPLE_DISPLAY_TYPE,flags,nullptr,value.data(),n);value.resize(n-1);return Utf8(value);
}
void ReadSigner(HANDLE state,FileSignatureEvidence& evidence) {
    // Resolve the documented optional provider helpers from the already loaded
    // system Wintrust module. Never load a DLL from a user-writable directory.
    HMODULE module=GetModuleHandleW(L"wintrust.dll");
    auto provider=reinterpret_cast<decltype(&WTHelperProvDataFromStateData)>(GetProcAddress(module,"WTHelperProvDataFromStateData"));
    auto signer=reinterpret_cast<decltype(&WTHelperGetProvSignerFromChain)>(GetProcAddress(module,"WTHelperGetProvSignerFromChain"));
    if(!provider||!signer||!state)return;
    auto data=provider(state);if(!data)return;
    auto item=signer(data,0,FALSE,0);if(!item||!item->pasCertChain||!item->csCertChain)return;
    for(DWORD i=0;i<std::min<DWORD>(item->csCertChain,16);++i) {
        auto cert=item->pasCertChain[i].pCert;if(!cert)continue;
        auto name=CertificateName(cert);evidence.chain.push_back(name);
        if(i==0){evidence.publisher=name;evidence.issuer=CertificateName(cert,CERT_NAME_ISSUER_FLAG);}
    }
}
bool IsInvalid(LONG status) {
    switch(status) {
    case TRUST_E_BAD_DIGEST:case TRUST_E_EXPLICIT_DISTRUST:case CERT_E_UNTRUSTEDROOT:
    case CERT_E_CHAINING:case CERT_E_EXPIRED:case CERT_E_REVOKED:case CERT_E_WRONG_USAGE:
    case TRUST_E_SUBJECT_NOT_TRUSTED:case TRUST_E_CERT_SIGNATURE:return true;
    default:return false; // I/O, unsupported provider or missing cache is unavailable.
    }
}
LONG Verify(WINTRUST_DATA& data,FileSignatureEvidence& evidence) {
    data.cbStruct=sizeof(data);data.dwUIChoice=WTD_UI_NONE;data.fdwRevocationChecks=WTD_REVOKE_NONE;
    data.dwStateAction=WTD_STATEACTION_VERIFY;
    data.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL|WTD_REVOCATION_CHECK_NONE;
    GUID policy=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status=WinVerifyTrust(nullptr,&policy,&data);
    ReadSigner(data.hWVTStateData,evidence);
    data.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(nullptr,&policy,&data);return status;
}
}
FileSignatureEvidence InspectFileSignature(const std::wstring& path,HANDLE stableHandle) {
    FileSignatureEvidence evidence;
    HANDLE handle=stableHandle;
    const bool owned=!handle||handle==INVALID_HANDLE_VALUE;
    if(owned)handle=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(handle==INVALID_HANDLE_VALUE){evidence.status=GetLastError();return evidence;}
    struct Close {HANDLE h;bool owned;~Close(){if(owned)CloseHandle(h);}} close{handle,owned};
    LARGE_INTEGER size{};
    if(!GetFileSizeEx(handle,&size)||size.QuadPart<0||size.QuadPart>64LL*1024*1024){evidence.status=ERROR_FILE_TOO_LARGE;return evidence;}
    WINTRUST_FILE_INFO file{};file.cbStruct=sizeof(file);file.pcwszFilePath=path.c_str();file.hFile=handle;
    WINTRUST_DATA data{};data.dwUnionChoice=WTD_CHOICE_FILE;data.pFile=&file;
    evidence.embeddedStatus=Verify(data,evidence);evidence.status=evidence.embeddedStatus;
    if(evidence.status==ERROR_SUCCESS){evidence.state=FileSignatureState::Signed;evidence.method="embedded";return evidence;}
    FileSignatureEvidence embedded=evidence;
    bool unavailable=false,found=false;
    for(const auto* algorithm:{BCRYPT_SHA256_ALGORITHM,BCRYPT_SHA1_ALGORITHM}) {
        HCATADMIN admin{};
        if(!CryptCATAdminAcquireContext2(&admin,nullptr,algorithm,nullptr,0)){unavailable=true;continue;}
        struct Release {HCATADMIN h;~Release(){CryptCATAdminReleaseContext(h,0);}} release{admin};
        DWORD length=0;LARGE_INTEGER zero{};SetFilePointerEx(handle,zero,nullptr,FILE_BEGIN);
        CryptCATAdminCalcHashFromFileHandle2(admin,handle,&length,nullptr,0);
        if(!length||length>128){unavailable=true;continue;}
        std::vector<BYTE> hash(length);SetFilePointerEx(handle,zero,nullptr,FILE_BEGIN);
        if(!CryptCATAdminCalcHashFromFileHandle2(admin,handle,&length,hash.data(),0)){unavailable=true;continue;}
        HCATINFO previous=nullptr;
        // EnumCatalog consumes/releases its previous context. Release only the
        // current result on early exit or at the explicit bounded limit.
        for(unsigned index=0;index<16;++index) {
            HCATINFO catalog=CryptCATAdminEnumCatalogFromHash(admin,hash.data(),length,0,previous?&previous:nullptr);
            previous=catalog;if(!catalog)break;found=true;
            CATALOG_INFO info{};info.cbStruct=sizeof(info);
            if(CryptCATCatalogInfoFromContext(catalog,&info,0)) {
                std::wstring tag;constexpr wchar_t hex[]=L"0123456789ABCDEF";
                for(DWORD i=0;i<length;++i){tag+=hex[hash[i]>>4];tag+=hex[hash[i]&15];}
                WINTRUST_CATALOG_INFO member{};member.cbStruct=sizeof(member);member.pcwszCatalogFilePath=info.wszCatalogFile;
                member.pcwszMemberTag=tag.c_str();member.pcwszMemberFilePath=path.c_str();member.hMemberFile=handle;
                member.pbCalculatedFileHash=hash.data();member.cbCalculatedFileHash=length;member.hCatAdmin=admin;
                WINTRUST_DATA trust{};trust.dwUnionChoice=WTD_CHOICE_CATALOG;trust.pCatalog=&member;
                FileSignatureEvidence candidate;candidate.embeddedStatus=embedded.embeddedStatus;candidate.method="catalog";
                candidate.catalogStatus=Verify(trust,candidate);candidate.status=candidate.catalogStatus;
                if(candidate.status==ERROR_SUCCESS){candidate.state=FileSignatureState::Signed;CryptCATAdminReleaseCatalogContext(admin,catalog,0);return candidate;}
                evidence=candidate;
                if(!IsInvalid(candidate.status))unavailable=true;
            }else unavailable=true;
        }
        if(previous)CryptCATAdminReleaseCatalogContext(admin,previous,0);
    }
    if(IsInvalid(embedded.status))evidence=embedded;
    evidence.state=IsInvalid(evidence.status)?FileSignatureState::Invalid:
        (!found&&!unavailable&&embedded.status==TRUST_E_NOSIGNATURE?FileSignatureState::Unsigned:FileSignatureState::Unavailable);
    return evidence;
}
std::string DescribeFileSignature(const FileSignatureEvidence& evidence) {
    std::string label;
    switch(evidence.state) {
    case FileSignatureState::Signed:label="trusted "+evidence.method+" Authenticode";break;
    case FileSignatureState::Unsigned:label="no embedded or matching catalog signature found";break;
    case FileSignatureState::Invalid:
        switch(evidence.status) {
        case TRUST_E_BAD_DIGEST:label="signature digest mismatch";break;
        case CERT_E_UNTRUSTEDROOT:label="untrusted certificate root (may be self-signed)";break;
        case CERT_E_EXPIRED:label="signature trust failed: certificate expired";break;
        case CERT_E_REVOKED:label="signature trust failed: certificate revoked in available trust data";break;
        default:label="signature trust failed";break;
        }break;
    default:label="signature verification unavailable";break;
    }
    std::ostringstream out;out<<label<<"; status=0x"<<std::hex<<static_cast<unsigned long>(evidence.status);
    out<<"; cache only; revocation not freshly checked; kernel signing policy not evaluated";return out.str();
}
FileSignatureState ReviewExecutableSignature(const std::wstring& path) {return InspectFileSignature(path).state;}
}
