#pragma once
#include "scanner/DllBackingIdentity.hpp"
#include "scanner/DllExports.hpp"
#include "scanner/ExecutionReview.hpp"
#include "scanner/MemoryScanner.hpp"
#include "scanner/ContextObservations.hpp"
#include <TlHelp32.h>
#include <wintrust.h>
#include <softpub.h>
#include <sfc.h>
#pragma comment(lib,"sfc.lib")
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")
#include <array>
#include <algorithm>
#include <chrono>
#include <map>
#include <set>

namespace scanner {
struct NativeLibraryFacts {
    bool completeInventory{}, completeDependencies{}, declaredDll{}, stableIdentity{};
    FileSignatureState signature{FileSignatureState::Unavailable};
    bool completeExports{}, declaredJavaEntry{}, importedByOtherImage{};
    bool verifiedExpectedOrigin{};
};
// A qualified provenance review, never an assertion that a loader had an
// external caller. Legitimate dynamically loaded native plugins can match.
inline bool NeedsNativeLibraryReview(const NativeLibraryFacts& f) {
    return f.completeInventory&&f.completeDependencies&&f.declaredDll&&f.stableIdentity&&
        !f.importedByOtherImage&&!f.verifiedExpectedOrigin;
}
namespace native_library_review {
inline std::string Key(std::string s){for(auto& c:s){if(c>='A'&&c<='Z')c+=32;if(c=='/')c='\\';}return s;}
inline std::string Utf8(const std::wstring& s){const auto n=WideCharToMultiByte(CP_UTF8,0,s.data(),int(s.size()),nullptr,0,nullptr,nullptr);std::string out(n,0);if(n)WideCharToMultiByte(CP_UTF8,0,s.data(),int(s.size()),out.data(),n,nullptr,nullptr);return out;}
inline std::string Basename(const std::string& path){auto at=path.find_last_of("/\\");return Key(path.substr(at==path.npos?0:at+1));}

// Return the certificate of the signer actually selected by successful embedded
// WinTrust verification, rather than trusting a certificate merely stored in PE.
inline std::vector<BYTE> VerifiedPublisher(const std::wstring& path){
    WINTRUST_FILE_INFO file{};file.cbStruct=sizeof(file);file.pcwszFilePath=path.c_str();
    WINTRUST_DATA data{};data.cbStruct=sizeof(data);data.dwUIChoice=WTD_UI_NONE;
    data.fdwRevocationChecks=WTD_REVOKE_NONE;data.dwUnionChoice=WTD_CHOICE_FILE;data.pFile=&file;
    data.dwStateAction=WTD_STATEACTION_VERIFY;data.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID policy=WINTRUST_ACTION_GENERIC_VERIFY_V2;std::vector<BYTE> result;
    if(WinVerifyTrust(nullptr,&policy,&data)==ERROR_SUCCESS){
        auto provider=WTHelperProvDataFromStateData(data.hWVTStateData);
        auto signer=provider?WTHelperGetProvSignerFromChain(provider,0,FALSE,0):nullptr;
        if(signer&&signer->csCertChain&&signer->pasCertChain[0].pCert){
            std::array<BYTE,32> hash{};DWORD size=DWORD(hash.size());
            if(CertGetCertificateContextProperty(signer->pasCertChain[0].pCert,CERT_SHA256_HASH_PROP_ID,hash.data(),&size)&&size==hash.size())result.assign(hash.begin(),hash.end());
        }
    }
    data.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(nullptr,&policy,&data);return result;
}
inline std::wstring CanonicalFile(HANDLE file){
    std::wstring value(32768,0);auto n=GetFinalPathNameByHandleW(file,value.data(),DWORD(value.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_NT);
    if(!n||n>=value.size())return {};value.resize(n);return value;
}
struct RuntimeOrigin {
    HANDLE pinned{INVALID_HANDLE_VALUE};std::wstring directory;std::vector<BYTE> publisher;
    RuntimeOrigin()=default;RuntimeOrigin(const RuntimeOrigin&)=delete;
    ~RuntimeOrigin(){if(pinned!=INVALID_HANDLE_VALUE)CloseHandle(pinned);}
    void Inspect(HANDLE process){
        std::wstring path(32768,0),native(32768,0);DWORD size=DWORD(path.size()),nativeSize=DWORD(native.size());
        if(!QueryFullProcessImageNameW(process,0,path.data(),&size)||!QueryFullProcessImageNameW(process,PROCESS_NAME_NATIVE,native.data(),&nativeSize))return;
        path.resize(size);native.resize(nativeSize);
        pinned=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(pinned==INVALID_HANDLE_VALUE)return;
        const auto canonical=CanonicalFile(pinned);FILE_ATTRIBUTE_TAG_INFO attributes{};
        if(canonical.empty()||_wcsicmp(canonical.c_str(),native.c_str())||
           !GetFileInformationByHandleEx(pinned,FileAttributeTagInfo,&attributes,sizeof(attributes))||
           (attributes.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return;
        publisher=VerifiedPublisher(path);if(publisher.empty())return;
        const auto slash=canonical.find_last_of(L"\\");if(slash!=canonical.npos)directory=canonical.substr(0,slash+1);
    }
    bool Matches(HANDLE file,const std::wstring& path)const{
        if(directory.empty()||publisher.empty())return false;
        const auto canonical=CanonicalFile(file);
        return canonical.size()>directory.size()&&!_wcsnicmp(canonical.c_str(),directory.c_str(),directory.size())&&VerifiedPublisher(path)==publisher;
    }
};

struct Image {uintptr_t base{};size_t extent{};std::wstring path;};
inline bool Read(HANDLE p,const Image& image,size_t rva,void* dst,size_t size){SIZE_T got{};return image.base&&rva<=image.extent&&size<=image.extent-rva&&rva<=UINTPTR_MAX-image.base&&ReadProcessMemory(p,reinterpret_cast<void*>(image.base+rva),dst,size,&got)&&got==size;}
inline bool Dependencies(HANDLE p,const Image& image,std::set<std::string>& names,std::set<uintptr_t>& boundImages,const std::vector<Image>& inventory,const std::atomic<bool>& cancel,
        std::chrono::steady_clock::time_point deadline){
    IMAGE_DOS_HEADER dos{};IMAGE_NT_HEADERS64 nt{};
    if(!Read(p,image,0,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<64||dos.e_lfanew>4096||
       !Read(p,image,dos.e_lfanew,&nt,sizeof(nt))||nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64)||
       nt.OptionalHeader.NumberOfRvaAndSizes>16||nt.OptionalHeader.SizeOfImage!=image.extent)return false;
    for(unsigned which:{unsigned(IMAGE_DIRECTORY_ENTRY_IMPORT),unsigned(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)}){
        if(which>=nt.OptionalHeader.NumberOfRvaAndSizes)continue;
        const auto dir=nt.OptionalHeader.DataDirectory[which];if(!dir.VirtualAddress&&!dir.Size)continue;
        const size_t stride=which==IMAGE_DIRECTORY_ENTRY_IMPORT?20:32;
        if(!dir.VirtualAddress||dir.Size<stride||dir.Size>4*1024*1024||dir.VirtualAddress>image.extent||dir.Size>image.extent-dir.VirtualAddress)return false;
        bool ended=false;
        for(size_t at=0;at+stride<=dir.Size&&at/stride<512;at+=stride){
            if(cancel.load()||std::chrono::steady_clock::now()>=deadline)return false;
            std::array<DWORD,8> row{};if(!Read(p,image,size_t(dir.VirtualAddress)+at,row.data(),stride))return false;
            if(std::all_of(row.begin(),row.end(),[](DWORD x){return x==0;})){ended=true;break;}
            if(which==IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT&&row[0]!=1)return false; // RVA descriptors only.
            const auto rva=row[which==IMAGE_DIRECTORY_ENTRY_IMPORT?3:1];
            if(!rva||rva>=image.extent)return false;
            const auto size=(std::min<size_t>)(512,image.extent-rva);std::array<char,512> text{};
            if(!Read(p,image,rva,text.data(),size))return false;
            const auto end=static_cast<const char*>(memchr(text.data(),0,size));if(!end||end==text.data())return false;
            std::string name(text.data(),size_t(end-text.data()));
            if(name.find_first_of("/\\:")!=name.npos)return false;
            names.insert(Key(name));if(names.size()>4096)return false;
            const auto iat=row[which==IMAGE_DIRECTORY_ENTRY_IMPORT?4:3];if(!iat||iat>=image.extent)return false;
            bool thunkEnd=false;
            for(size_t index=0;index<8192&&!thunkEnd;){
                if(cancel.load()||std::chrono::steady_clock::now()>=deadline)return false;
                if(index>(image.extent-iat)/8)return false;
                const auto available=(image.extent-iat-index*8)/8;
                const auto count=(std::min<size_t>)(64,(std::min<size_t>)(available,8192-index));
                if(!count)return false;std::array<uint64_t,64> slots{};
                if(!Read(p,image,size_t(iat)+index*8,slots.data(),count*8))return false;
                for(size_t slot=0;slot<count;++slot){const auto address=uintptr_t(slots[slot]);if(!address){thunkEnd=true;break;}
                    auto destination=std::upper_bound(inventory.begin(),inventory.end(),address,[](uintptr_t a,const Image& b){return a<b.base;});
                    if(destination!=inventory.begin()){--destination;if(destination->base!=image.base&&address>=destination->base&&address-destination->base<destination->extent)boundImages.insert(destination->base);}
                }
                index+=count;
            }
            if(!thunkEnd)return false;
        }
        if(!ended)return false;
    }
    IMAGE_NT_HEADERS64 again{};return Read(p,image,dos.e_lfanew,&again,sizeof(again))&&!std::memcmp(&nt,&again,sizeof(nt));
}
}

inline void ReviewUnattributedNativeLibraries(HANDLE process,uint32_t pid,ScanSummary& summary,const std::atomic<bool>& cancel){
    using namespace native_library_review;
    if(cancel.load()||!pid||GetProcessId(process)!=pid){summary.activity.push_back({"native_library_provenance","unavailable",0});return;}
    FILETIME born{},exit{},kernel{},user{},againBorn{};
    if(!GetProcessTimes(process,&born,&exit,&kernel,&user)||WaitForSingleObject(process,0)!=WAIT_TIMEOUT){summary.activity.push_back({"native_library_provenance","unavailable",0});return;}
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    RuntimeOrigin runtime;runtime.Inspect(process);
    auto inventory=[&](bool& complete){
        std::vector<Image> images;complete=false;HANDLE snap=INVALID_HANDLE_VALUE;
        for(int i=0;i<3;++i){snap=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);if(snap!=INVALID_HANDLE_VALUE||GetLastError()!=ERROR_BAD_LENGTH)break;}
        if(snap==INVALID_HANDLE_VALUE)return images;
        MODULEENTRY32W module{};module.dwSize=sizeof(module);
        if(Module32FirstW(snap,&module)){
            do{if(images.size()>=512||wcsnlen(module.szExePath,MAX_PATH)>=MAX_PATH-1){CloseHandle(snap);return images;}
                images.push_back({reinterpret_cast<uintptr_t>(module.modBaseAddr),module.modBaseSize,module.szExePath});
            }while(Module32NextW(snap,&module));complete=GetLastError()==ERROR_NO_MORE_FILES;
        }
        CloseHandle(snap);std::sort(images.begin(),images.end(),[](const auto& a,const auto& b){return a.base<b.base;});return images;
    };
    bool complete=false;const auto images=inventory(complete);bool dependencyComplete=complete;
    std::set<std::string> imports;std::set<uintptr_t> boundImages;std::map<std::string,size_t> basenames;
    for(const auto& image:images)++basenames[Basename(Utf8(image.path))];
    for(const auto& image:images){
        if(!Dependencies(process,image,imports,boundImages,images,cancel,deadline))dependencyComplete=false;
    }
    std::vector<Detection> pending;size_t checked=0,unknown=0,declaredJava=0;
    for(const auto& image:images){
        if(cancel.load()||checked>=64||std::chrono::steady_clock::now()>=deadline)break;
        const auto basename=Basename(Utf8(image.path));
        // A second DLL borrowing java.dll/lwjgl.dll/etc. must not inherit a
        // first module's import relationship merely because names collide.
        if(boundImages.contains(image.base)||(imports.contains(basename)&&basenames[basename]==1)||!IsDeclaredDllImage(process,image.base))continue;
        ++checked;const auto exports=ReadDllExports(process,image.base);if(!exports.valid)++unknown;
        bool javaEntry=false;for(const auto& e:exports.named)if(!e.forwarded&&(e.name=="JNI_OnLoad"||e.name=="Agent_OnLoad"||e.name=="Agent_OnAttach"||e.name.starts_with("Java_")))javaEntry=true;
        if(javaEntry)++declaredJava;
        const auto first=InspectDllBackingIdentity(process,pid,image.base,image.path);
        if(first.relation!=DllBackingRelation::Same){++unknown;continue;}
        FILE_ID_INFO idBefore{},idAfter{};
        if(!DllLocalFileIdentity(image.path,idBefore)){++unknown;continue;}
        // Pin this file object without write/delete sharing while its signature
        // is checked. Identity alone would not rule out an in-place rewrite.
        HANDLE file=CreateFileW(image.path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(file==INVALID_HANDLE_VALUE){++unknown;continue;}
        struct CloseFile{HANDLE h;~CloseFile(){CloseHandle(h);}}closeFile{file};
        FILE_ID_INFO pinned{};FILE_ATTRIBUTE_TAG_INFO attributes{};LARGE_INTEGER length{};
        if(!GetFileInformationByHandleEx(file,FileIdInfo,&pinned,sizeof(pinned))||!SameDllFileIdentity(idBefore,pinned)||
           !GetFileInformationByHandleEx(file,FileAttributeTagInfo,&attributes,sizeof(attributes))||
           (attributes.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||!GetFileSizeEx(file,&length)||
           length.QuadPart<=0||length.QuadPart>64LL*1024*1024){++unknown;continue;}
        const auto signature=ReviewExecutableSignature(image.path);
        const bool expected=signature==FileSignatureState::Signed&&(SfcIsFileProtected(nullptr,image.path.c_str())||runtime.Matches(file,image.path));
        const auto second=InspectDllBackingIdentity(process,pid,image.base,image.path);
        const bool stable=second.relation==DllBackingRelation::Same&&first.mappedPath==second.mappedPath&&
            DllLocalFileIdentity(image.path,idAfter)&&SameDllFileIdentity(idBefore,idAfter);
        const NativeLibraryFacts facts{complete,dependencyComplete,true,stable,signature,exports.valid,javaEntry,false,expected};
        if(!NeedsNativeLibraryReview(facts))continue;
        Detection d;d.message="Unattributed native library in Java (review)";d.severity=Severity::Warning;d.hits=1;
        d.baseAddress=image.base;d.sourceFile=Utf8(image.path);
        d.evidence="A stable loader-listed DLL has matching kernel/loader file identities and no import/delay-import reference from the complete current image inventory. Expected platform/runtime provenance was not verified. A signature or declared JNI/JVMTI entrypoint alone does not establish an expected loading relationship. "
            "The source process, loading API and caller were not observed. Legitimate dynamically loaded plugins can have this shape; this is not proof of external injection or cheating. "
            "Module presence does not require a live injector, a surviving loader thread, a client string or private executable memory.";
        pending.push_back(std::move(d));
    }
    bool budgetReached=checked>=64||std::chrono::steady_clock::now()>=deadline;
    bool secondComplete=false;const auto after=inventory(secondComplete);
    bool same=complete&&secondComplete&&images.size()==after.size()&&GetProcessTimes(process,&againBorn,&exit,&kernel,&user)&&
        !CompareFileTime(&born,&againBorn)&&WaitForSingleObject(process,0)==WAIT_TIMEOUT;
    if(same)for(size_t i=0;i<images.size();++i)if(images[i].base!=after[i].base||images[i].extent!=after[i].extent||images[i].path!=after[i].path){same=false;break;}
    if(same&&!cancel.load())for(auto& d:pending)RecordNonVerdictObservation(summary,std::move(d));
    summary.activity.push_back({"native_library_provenance",!same?"unavailable":(!dependencyComplete||unknown||budgetReached)?"limited":"observed",checked});
    summary.notes.push_back("Native library provenance review: "+std::to_string(checked)+" root images checked; "+std::to_string(unknown)+" unavailable identities/exports; "+std::to_string(declaredJava)+" declare Java/agent entrypoints (declarations are not trust). "
        "Three-second/64-candidate/512-image bounds. All import and RVA delay-import tables and the same live inventory are required before absence of a dependency can support a review. "
        "Signed and Java-entrypoint roots are eligible; only verified Windows-protected files or co-located libraries with the verified runtime publisher are excluded. Dynamic GetProcAddress/plugin loading and unavailable metadata remain ambiguous; missing coverage is not a clean result. Inventory/dependencies: "+
        std::string(same?"stable":"unavailable/changed")+"/"+(dependencyComplete?"complete":"incomplete")+"; images "+std::to_string(images.size())+"/"+std::to_string(after.size())+
        (std::chrono::steady_clock::now()>=deadline?"; time budget reached":""));
}
}
