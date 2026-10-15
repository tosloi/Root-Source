#include "scanner/ExecutionReview.hpp"
#include <Windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>
#include <vector>
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")
namespace scanner {
FileSignatureState ReviewExecutableSignature(const std::wstring& path) {
    WINTRUST_FILE_INFO file{};file.cbStruct=sizeof(file);file.pcwszFilePath=path.c_str();
    WINTRUST_DATA data{};data.cbStruct=sizeof(data);data.dwUIChoice=WTD_UI_NONE;data.fdwRevocationChecks=WTD_REVOKE_NONE;
    data.dwUnionChoice=WTD_CHOICE_FILE;data.pFile=&file;data.dwStateAction=WTD_STATEACTION_VERIFY;
    data.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL;GUID policy=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status=WinVerifyTrust(nullptr,&policy,&data);data.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(nullptr,&policy,&data);
    if(status==ERROR_SUCCESS)return FileSignatureState::Signed;
    if(status!=TRUST_E_NOSIGNATURE)return FileSignatureState::Invalid;
    // Windows binaries may be catalog signed without embedded Authenticode.
    HANDLE handle=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(handle==INVALID_HANDLE_VALUE)return FileSignatureState::Unavailable;
    LARGE_INTEGER size{};
    if(!GetFileSizeEx(handle,&size)||size.QuadPart<0||size.QuadPart>64LL*1024*1024){CloseHandle(handle);return FileSignatureState::Unavailable;}
    bool unavailable=false,foundCatalog=false;
    for(const auto* algorithm:{BCRYPT_SHA256_ALGORITHM,BCRYPT_SHA1_ALGORITHM}) {
        HCATADMIN admin{};
        if(!CryptCATAdminAcquireContext2(&admin,nullptr,algorithm,nullptr,0)){unavailable=true;continue;}
        DWORD length=0;
        CryptCATAdminCalcHashFromFileHandle2(admin,handle,&length,nullptr,0);
        if(!length||length>128){unavailable=true;CryptCATAdminReleaseContext(admin,0);continue;}
        std::vector<BYTE> hash(length);
        LARGE_INTEGER zero{};SetFilePointerEx(handle,zero,nullptr,FILE_BEGIN);
        if(!CryptCATAdminCalcHashFromFileHandle2(admin,handle,&length,hash.data(),0)){unavailable=true;CryptCATAdminReleaseContext(admin,0);continue;}
        HCATINFO catalog=CryptCATAdminEnumCatalogFromHash(admin,hash.data(),length,0,nullptr);
        if(catalog){
            foundCatalog=true;CATALOG_INFO info{};info.cbStruct=sizeof(info);
            if(CryptCATCatalogInfoFromContext(catalog,&info,0)) {
                std::wstring tag;const wchar_t* hex=L"0123456789ABCDEF";for(DWORD i=0;i<length;++i){tag+=hex[hash[i]>>4];tag+=hex[hash[i]&15];}
                WINTRUST_CATALOG_INFO member{};member.cbStruct=sizeof(member);member.pcwszCatalogFilePath=info.wszCatalogFile;
                member.pcwszMemberTag=tag.c_str();member.pcwszMemberFilePath=path.c_str();member.hMemberFile=handle;member.pbCalculatedFileHash=hash.data();member.cbCalculatedFileHash=length;member.hCatAdmin=admin;
                WINTRUST_DATA trust{};trust.cbStruct=sizeof(trust);trust.dwUIChoice=WTD_UI_NONE;trust.fdwRevocationChecks=WTD_REVOKE_NONE;
                trust.dwUnionChoice=WTD_CHOICE_CATALOG;trust.pCatalog=&member;trust.dwStateAction=WTD_STATEACTION_VERIFY;trust.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL;
                LONG result=WinVerifyTrust(nullptr,&policy,&trust);trust.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(nullptr,&policy,&trust);
                CryptCATAdminReleaseCatalogContext(admin,catalog,0);CryptCATAdminReleaseContext(admin,0);
                if(result==ERROR_SUCCESS){CloseHandle(handle);return FileSignatureState::Signed;}continue;
            }
            unavailable=true;CryptCATAdminReleaseCatalogContext(admin,catalog,0);
        }
        CryptCATAdminReleaseContext(admin,0);
    }
    CloseHandle(handle);
    return foundCatalog?FileSignatureState::Invalid:(unavailable?FileSignatureState::Unavailable:FileSignatureState::Unsigned);
}

}
