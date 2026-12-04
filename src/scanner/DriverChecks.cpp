#include "scanner/DriverChecks.hpp"
#include "scanner/DriverRules.generated.hpp"
#include <Windows.h>
#include <winternl.h>
#include <psapi.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <iomanip>
#include <memory>
#include <set>
#include <sstream>
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"psapi.lib")
namespace scanner {
namespace {
struct Close {HANDLE h{INVALID_HANDLE_VALUE};~Close(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}};
std::string Utf8(const std::wstring& value) {
    int n=WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0,nullptr,nullptr);
    if(n<=0)return {};std::string out(n,'\0');
    WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),n,nullptr,nullptr);return out;
}
std::wstring Lower(std::wstring text){for(auto& c:text)c=towlower(c);return text;}
bool Prefix(const std::wstring& value,const wchar_t* prefix){return Lower(value).starts_with(Lower(prefix));}
void Note(ScanSummary& summary,const std::string& note) {summary.notes.push_back("Drivers: "+note);}
bool Hint(const std::wstring& name) {
    static constexpr const wchar_t* names[]={L"gdrv.sys",L"mhyprot2.sys",L"kprocesshacker.sys",L"procexp.sys",L"procexp152.sys",
        L"rtcore64.sys",L"eneio64.sys",L"iqvw64e.sys",L"dbutil_2_3.sys",L"asiodrv.sys",L"speedfan.sys",L"atillk64.sys",
        L"cpuz141.sys",L"directio64.sys",L"gva.sys",L"amifldrv64.sys",L"pcileech.sys",L"mapmem.sys",L"winio64.sys",L"inpoutx64.sys"};
    return std::any_of(std::begin(names),std::end(names),[&](auto candidate){return name==candidate;});
}
HANDLE OpenStableLocal(const std::wstring& path) {
    if(path.size()<3||path[1]!=L':'||path[2]!=L'\\'||GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)return INVALID_HANDLE_VALUE;
    wchar_t device[32768]{};
    if(!QueryDosDeviceW(path.substr(0,2).c_str(),device,32768)||!Prefix(device,L"\\Device\\HarddiskVolume"))return INVALID_HANDLE_VALUE;
    std::wstring native=std::wstring(device)+path.substr(2);if(native.size()>32766)return INVALID_HANDLE_VALUE;
    UNICODE_STRING name{};name.Buffer=native.data();name.Length=static_cast<USHORT>(native.size()*2);name.MaximumLength=name.Length;
    OBJECT_ATTRIBUTES attributes{};attributes.Length=sizeof(attributes);attributes.ObjectName=&name;attributes.Attributes=0x40|0x1000;
    using Create=LONG(NTAPI*)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
    auto create=reinterpret_cast<Create>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));
    if(!create)return INVALID_HANDLE_VALUE;HANDLE handle{};IO_STATUS_BLOCK io{};
    // Deny concurrent writes/deletion; no device driver is ever opened/loaded.
    if(create(&handle,GENERIC_READ|SYNCHRONIZE,&attributes,&io,nullptr,0,FILE_SHARE_READ,1,0x20|0x40,nullptr,0)<0)return INVALID_HANDLE_VALUE;
    return handle;
}
std::string HashHandle(HANDLE handle,const std::atomic<bool>& cancel) {
    BCRYPT_ALG_HANDLE algorithm{};if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return {};
    struct Algorithm {BCRYPT_ALG_HANDLE h;~Algorithm(){BCryptCloseAlgorithmProvider(h,0);}} owned{algorithm};
    DWORD size{},got{};if(BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&size),sizeof(size),&got,0)<0||size>1048576)return {};
    std::vector<BYTE> object(size);BCRYPT_HASH_HANDLE hash{};
    if(BCryptCreateHash(algorithm,&hash,object.data(),size,nullptr,0,0)<0)return {};
    struct Hash {BCRYPT_HASH_HANDLE h;~Hash(){BCryptDestroyHash(h);}} owner{hash};
    std::array<BYTE,65536> buffer{};LARGE_INTEGER zero{};if(!SetFilePointerEx(handle,zero,nullptr,FILE_BEGIN))return {};
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    for(;;) {
        if(cancel.load()||std::chrono::steady_clock::now()>deadline)return {};
        DWORD bytes{};if(!ReadFile(handle,buffer.data(),static_cast<DWORD>(buffer.size()),&bytes,nullptr))return {};
        if(!bytes)break;if(BCryptHashData(hash,buffer.data(),bytes,0)<0)return {};
    }
    std::array<BYTE,32> digest{};if(BCryptFinishHash(hash,digest.data(),32,0)<0)return {};
    std::ostringstream out;for(auto byte:digest)out<<std::hex<<std::setw(2)<<std::setfill('0')<<static_cast<unsigned>(byte);return out.str();
}
bool DebugEnabled() {
    HANDLE token{};if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return false;Close close{token};
    LUID expected{};if(!LookupPrivilegeValueW(nullptr,L"SeDebugPrivilege",&expected))return false;
    DWORD size{};GetTokenInformation(token,TokenPrivileges,nullptr,0,&size);if(!size||size>65536)return false;
    std::vector<BYTE> bytes(size);if(!GetTokenInformation(token,TokenPrivileges,bytes.data(),size,&size))return false;
    auto privileges=reinterpret_cast<TOKEN_PRIVILEGES*>(bytes.data());
    for(DWORD i=0;i<privileges->PrivilegeCount;++i) {
        const auto& item=privileges->Privileges[i];
        if(item.Luid.LowPart==expected.LowPart&&item.Luid.HighPart==expected.HighPart)return (item.Attributes&SE_PRIVILEGE_ENABLED)!=0;
    }return false;
}
class ScopedDebugPrivilege {
    HANDLE token{};
    TOKEN_PRIVILEGES previous{};
    bool restore{};
public:
    ScopedDebugPrivilege() {
        if(DebugEnabled()||!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_ADJUST_PRIVILEGES,&token))return;
        TOKEN_PRIVILEGES requested{};requested.PrivilegeCount=1;
        if(!LookupPrivilegeValueW(nullptr,L"SeDebugPrivilege",&requested.Privileges[0].Luid))return;
        requested.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;DWORD bytes{};
        SetLastError(ERROR_SUCCESS);
        BOOL ok=AdjustTokenPrivileges(token,FALSE,&requested,sizeof(previous),&previous,&bytes);
        // This enables only a privilege already assigned to this token. It does
        // not elevate, prompt for UAC, grant rights or change machine policy.
        restore=ok&&previous.PrivilegeCount!=0;
    }
    ~ScopedDebugPrivilege() {
        if(token){if(restore)AdjustTokenPrivileges(token,FALSE,&previous,0,nullptr,nullptr);CloseHandle(token);}
    }
};
}
std::span<const DriverHashRule> BundledDriverRules(){return kDriverHashRules;}
std::string DriverEnumerationProblem(const DriverEnumerationState& state) {
    if(!state.success)return "loaded-driver enumeration failed; loaded coverage is incomplete";
    if(state.requiredBytes%sizeof(void*))return "invalid driver enumeration byte count; loaded coverage is incomplete";
    const size_t count=state.requiredBytes/sizeof(void*);
    if(count>state.capacity)return "driver enumeration exceeded the bounded buffer; loaded coverage is incomplete";
    if(!count)return "no loaded-driver entries returned; this is not proof of a clean system";
    if(!state.nonNull)return "loaded-driver bases are all NULL; Windows 11 24H2+ requires enabled SeDebugPrivilege; loaded coverage is unavailable";
    if(state.nonNull<count)return "some loaded-driver bases are NULL; loaded coverage is incomplete";
    return {};
}
std::wstring NormalizeDriverPath(const std::wstring& raw) {
    if(raw.empty()||raw.size()>32000||raw.find(L'\0')!=std::wstring::npos)return {};
    std::wstring value=raw;for(auto& c:value)if(c==L'/')c=L'\\';
    if(value.front()==L'"'){auto end=value.find(L'"',1);if(end==std::wstring::npos||end!=value.size()-1)return {};value=value.substr(1,end-1);}
    wchar_t windows[32768]{};if(!GetWindowsDirectoryW(windows,32768))return {};
    if(Prefix(value,L"\\SystemRoot\\"))value=std::wstring(windows)+value.substr(11);
    else if(Prefix(value,L"%SystemRoot%\\"))value=std::wstring(windows)+value.substr(12);
    else if(Prefix(value,L"%windir%\\"))value=std::wstring(windows)+value.substr(8);
    else if(Prefix(value,L"System32\\"))value=std::wstring(windows)+L"\\"+value;
    else if(Prefix(value,L"\\??\\"))value.erase(0,4);
    else if(Prefix(value,L"\\\\?\\"))value.erase(0,4);
    else if(Prefix(value,L"\\Device\\HarddiskVolume")) {
        wchar_t drives[512]{};if(!GetLogicalDriveStringsW(512,drives))return {};
        bool resolved=false;
        for(auto drive=drives;*drive;drive+=wcslen(drive)+1) {
            wchar_t name[3]={drive[0],L':',L'\0'},target[32768]{};
            if(QueryDosDeviceW(name,target,32768)) {
                std::wstring prefix=target;
                if(value.size()>prefix.size()&&value[prefix.size()]==L'\\'&&Prefix(value,prefix.c_str())) {
                    value=std::wstring(name)+value.substr(prefix.size());resolved=true;break;
                }
            }
        }if(!resolved)return {};
    }
    if(value.size()<3||!iswalpha(value[0])||value[1]!=L':'||value[2]!=L'\\'||value.find(L':',2)!=std::wstring::npos||
        value.find_first_of(L"*?\"<>|%")!=std::wstring::npos)return {};
    // Reject path traversal rather than silently resolving an ambiguous service path.
    for(const auto& part:std::filesystem::path(value))if(part==L".."||part==L".")return {};
    return value;
}
bool ReviewDriverFile(const DriverRecord& record,ScanSummary& summary,const std::atomic<bool>& cancel,
    std::span<const DriverHashRule> rules,const std::string& version,const std::function<bool()>& stillPresent) {
    if(cancel.load())return false;
    const auto path=NormalizeDriverPath(record.path);if(path.empty()){Note(summary,"unsupported/ambiguous local driver path: "+Utf8(record.path));return false;}
    Close file{OpenStableLocal(path)};if(file.h==INVALID_HANDLE_VALUE){Note(summary,"driver file inaccessible, redirected or changing: "+Utf8(path));return false;}
    BY_HANDLE_FILE_INFORMATION info{};
    if(!GetFileInformationByHandle(file.h,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return false;
    const uint64_t length=(uint64_t(info.nFileSizeHigh)<<32)|info.nFileSizeLow;
    if(length>64ULL*1024*1024){Note(summary,"driver file exceeds 64 MiB limit: "+Utf8(path));return false;}
    const auto hash=HashHandle(file.h,cancel);if(hash.empty()){Note(summary,"driver hash unavailable/cancelled/time limited: "+Utf8(path));return false;}
    const DriverHashRule* match=nullptr;
    for(const auto& rule:rules)if(hash==rule.sha256){match=&rule;break;}
    const bool nameHint=Hint(Lower(std::filesystem::path(path).filename().wstring()));
    if(!match&&!nameHint)return true;
    if(cancel.load())return false;
    const auto signature=InspectFileSignature(path,file.h);
    if(cancel.load())return false;
    if(record.scope==DriverScope::Loaded&&(!record.base||!stillPresent||!stillPresent())) {
        Note(summary,"loaded-driver identity changed or could not be rechecked: "+Utf8(path));return false;
    }
    Detection finding;finding.sourceFile=Utf8(path);finding.fileHash=hash;finding.hits=1;
    finding.signatureState=DescribeFileSignature(signature);finding.publisher=signature.publisher;finding.issuer=signature.issuer;
    finding.evidenceScope=record.scope==DriverScope::Loaded?"currently loaded driver path + on-disk file":"installed driver service + on-disk file";
    finding.ruleVersion=version;
    SYSTEMTIME now{};GetLocalTime(&now);std::ostringstream timestamp;timestamp<<std::setfill('0')<<std::setw(2)<<now.wHour<<":"<<std::setw(2)<<now.wMinute<<":"<<std::setw(2)<<now.wSecond;finding.timestamp=timestamp.str();
    if(match) {
        const bool malicious=std::string(match->kind)=="malicious";
        finding.message=std::string("Known ")+(malicious?"malicious":"vulnerable")+" driver hash (system integrity)";
        finding.severity=record.scope==DriverScope::Loaded?Severity::Detect:Severity::Warning;
        finding.ruleId=match->id;finding.ruleSource=match->source;
        finding.evidence="Exact full-file SHA-256 match to "+std::string(match->name)+". ";
        finding.evidence+=record.scope==DriverScope::Loaded?"The OS reported this driver path loaded and it was rechecked before recording. ":"A driver service references this file; a loaded image was not independently established. ";
        finding.evidence+="This establishes file reputation and host risk; it does not establish exploitation or Minecraft cheating. The disk hash does not attest loaded memory.";
    }else {
        finding.message="Driver filename requires review (system integrity)";finding.severity=Severity::Warning;
        finding.ruleId="ROOT-DRIVER-NAME-CONTEXT";finding.ruleSource="Root local filename context list";
        finding.evidence="The filename resembles a driver associated with security research. Its full-file SHA-256 did not match the selected bundled hash rules. Filename alone does not establish vulnerability, maliciousness or cheating.";
    }
    finding.evidence+=" Signature: "+finding.signatureState;
    if(!record.service.empty())finding.evidence+="; service="+Utf8(record.service);
    if(!signature.chain.empty()){finding.evidence+="; certificate chain (subject names): ";for(const auto& name:signature.chain)finding.evidence+=name+" / ";}
    summary.detections.push_back(std::move(finding));return true;
}
void ReviewSystemDrivers(ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    try {
        ScopedDebugPrivilege debug;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(12);
        size_t reviewed=0,failed=0,loaded=0,installed=0,pathFailures=0;
        uint64_t budget=256ULL*1024*1024;std::set<std::wstring> seen;
        auto review=[&](DriverRecord record,const std::function<bool()>& recheck=std::function<bool()>{}) {
            if(cancel.load()||std::chrono::steady_clock::now()>=deadline||reviewed>=512||!budget)return false;
            const auto path=NormalizeDriverPath(record.path);if(path.empty()){++pathFailures;return true;}
            if(!seen.insert(Lower(path)).second)return true;
            // A stable safe-open measures size before reserving aggregate I/O.
            Close file{OpenStableLocal(path)};LARGE_INTEGER length{};
            if(file.h==INVALID_HANDLE_VALUE||!GetFileSizeEx(file.h,&length)||length.QuadPart<0){++failed;return true;}
            if(static_cast<uint64_t>(length.QuadPart)>std::min<uint64_t>(budget,64ULL*1024*1024)){++failed;return true;}
            budget-=length.QuadPart;++reviewed;
            if(!ReviewDriverFile(record,summary,cancel,kDriverHashRules,kDriverRuleVersion,recheck))++failed;
            return true;
        };
        std::vector<LPVOID> bases(512,nullptr);DWORD needed{};BOOL ok=FALSE;
        for(unsigned attempt=0;attempt<4;++attempt) {
            std::fill(bases.begin(),bases.end(),nullptr);
            ok=EnumDeviceDrivers(bases.data(),static_cast<DWORD>(bases.size()*sizeof(void*)),&needed);
            if(!ok||needed<=bases.size()*sizeof(void*)||needed>8192*sizeof(void*))break;
            bases.resize(needed/sizeof(void*)+32,nullptr);
        }
        const auto count=std::min<size_t>(needed/sizeof(void*),bases.size());
        size_t valid=0;if(ok)for(size_t i=0;i<count;++i)if(bases[i])++valid;
        auto problem=DriverEnumerationProblem({ok!=FALSE,needed,bases.size(),valid});
        summary.notes.push_back("Drivers: "+(problem.empty()?std::string("loaded enumeration returned usable bases"):problem)+
            "; SeDebugPrivilege="+(DebugEnabled()?"enabled during driver inspection":"unavailable in this token")+
            " (existing privilege only; original state restored after this provider; no elevation prompt)");
        if(!problem.empty()) {
            Detection limitation;limitation.message="Driver inventory incomplete (system integrity)";
            limitation.severity=Severity::Warning;limitation.hits=1;limitation.evidence=problem+
                ". Installed service files are inspected separately. This is a scanner coverage warning, not evidence of cheating.";
            limitation.ruleId="ROOT-DRIVER-COVERAGE";limitation.ruleVersion=kDriverRuleVersion;
            limitation.ruleSource="Windows EnumDeviceDrivers API result";
            limitation.evidenceScope="scanner coverage";summary.detections.push_back(std::move(limitation));
        }
        if(ok)for(size_t i=0;i<count&&!cancel.load();++i) {
            if(!bases[i])continue;++loaded;std::array<wchar_t,32768> raw{};
            DWORD n=GetDeviceDriverFileNameW(bases[i],raw.data(),static_cast<DWORD>(raw.size()));
            if(!n||n>=raw.size()){++pathFailures;continue;}
            const auto base=bases[i];const auto initial=NormalizeDriverPath(raw.data());
            if(!review({raw.data(),{},reinterpret_cast<uintptr_t>(base),DriverScope::Loaded},[base,initial]{
                std::array<LPVOID,8192> current{};DWORD bytes{};
                if(!EnumDeviceDrivers(current.data(),sizeof(current),&bytes)||bytes>sizeof(current)||bytes%sizeof(void*))return false;
                if(std::find(current.begin(),current.begin()+bytes/sizeof(void*),base)==current.begin()+bytes/sizeof(void*))return false;
                std::array<wchar_t,32768> path{};DWORD n=GetDeviceDriverFileNameW(base,path.data(),static_cast<DWORD>(path.size()));
                return n&&n<path.size()&&!initial.empty()&&Lower(NormalizeDriverPath(path.data()))==Lower(initial);
            }))break;
        }
        // SCM inventory is read-only and remains useful if 24H2 hides bases.
        SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ENUMERATE_SERVICE|SC_MANAGER_CONNECT);
        if(manager) {
            struct ServiceClose {SC_HANDLE h;~ServiceClose(){CloseServiceHandle(h);}} close{manager};
            DWORD resume=0;
            for(unsigned page=0;page<4&&!cancel.load();++page) {
                std::vector<BYTE> buffer(256*1024);DWORD bytes{},returned{};
                BOOL success=EnumServicesStatusExW(manager,SC_ENUM_PROCESS_INFO,SERVICE_DRIVER,SERVICE_STATE_ALL,buffer.data(),static_cast<DWORD>(buffer.size()),&bytes,&returned,&resume,nullptr);
                DWORD error=success?ERROR_SUCCESS:GetLastError();
                if(!success&&error!=ERROR_MORE_DATA){Note(summary,"installed-driver enumeration failed, error="+std::to_string(error));break;}
                auto entries=reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
                bool exhausted=false;
                for(DWORD i=0;i<returned;++i) {
                    ++installed;
                    SC_HANDLE service=OpenServiceW(manager,entries[i].lpServiceName,SERVICE_QUERY_CONFIG);
                    if(!service){++failed;continue;}ServiceClose serviceClose{service};DWORD neededConfig{};
                    QueryServiceConfigW(service,nullptr,0,&neededConfig);
                    if(!neededConfig||neededConfig>65536){++failed;continue;}
                    std::vector<BYTE> config(neededConfig);auto value=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data());
                    if(!QueryServiceConfigW(service,value,neededConfig,&neededConfig)){++failed;continue;}
                    if(!review({value->lpBinaryPathName,entries[i].lpServiceName,0,DriverScope::Installed})){exhausted=true;break;}
                }
                if(exhausted||success)break;
                if(page==3)Note(summary,"installed-driver enumeration page limit reached; coverage incomplete");
            }
        }else Note(summary,"SCM unavailable, error="+std::to_string(GetLastError())+"; installed-driver coverage incomplete");
        std::ostringstream coverage;coverage<<"Drivers: "<<loaded<<" non-NULL loaded entries, "<<installed<<" service entries visited, "<<reviewed
            <<" unique files attempted, "<<failed<<" file/config failures, "<<pathFailures<<" unresolved paths; "<<kDriverHashRules.size()
            <<" exact hash rules, version "<<kDriverRuleVersion<<".";
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline||reviewed>=512||!budget)coverage<<" Budget/cancellation reached; coverage incomplete.";
        coverage<<" No history/Code Integrity/Sysmon correlation in this provider. No findings is not a clean-system certification.";
        summary.notes.push_back(coverage.str());
    }catch(const std::exception& error){summary.notes.push_back(std::string("Drivers: provider failed; remaining scan can continue: ")+error.what());}
}
}
