#pragma once
#include "scanner/MemoryScanner.hpp"
#include <algorithm>
#include <cctype>
namespace scanner {
__declspec(noinline) inline std::string FilelessIndicator(std::string text) {
    std::transform(text.begin(),text.end(),text.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
    auto has=[&](const char* token){return text.find(token)!=std::string::npos;};
    if(has("downloadstring") && (has("invoke-expression") || has("iex ") || has("iex(")))
        return "DownloadString and an expression-execution token in the same event";
    if((has("reflection.assembly") || has("[assembly]")) && has("::load(") && has("frombase64string"))
        return "Assembly.Load and FromBase64String tokens in the same event";
    if(has("virtualalloc") && has("getdelegateforfunctionpointer") && (has("marshal") || has("createthread")))
        return "Native allocation and unmanaged delegate invocation tokens in the same event";
    if((has(".png") || has(".jpg") || has(".jpeg") || has(".gif") || has(".bmp") || has(".ico")) &&
       (has("readallbytes") || has("downloaddata") || has("get-content")) &&
       (has("reflection.assembly") || has("::load(") || has("virtualalloc") || has("rundll32") || has("loadlibrary")))
        return "Image-path acquisition and code-loading API terms in the same event; an embedded GUI image is not proof of a disguised executable";
    // 5. ScriptBlock logging suppression via Set-PSBreakpoint on ScriptBlock
    if(has("set-psbreakpoint") && has("scriptblock"))
        return "ScriptBlock logging suppression: Set-PSBreakpoint used to suppress PowerShell event logging";

    // 6. AMSI bypass: In-memory patching of AmsiScanBuffer or AmsiUtils tampering
    if((has("amsiutils") && has("amsiinitfailed")) ||
       (has("amsiscanbuffer") && (has("virtualprotect") || has("0xc3") || has("patch") || has("copy"))))
        return "AMSI bypass: In-memory patching of AmsiScanBuffer or AmsiUtils detected";

    // 7. ETW telemetry tampering: EtwEventWrite patching
    if(has("etweventwrite") && (has("virtualprotect") || has("patch") || has("0xc3") || has("writeprocessmemory")))
        return "ETW telemetry tampering: EtwEventWrite patching detected";

    // 8. In-memory .NET assembly load / dynamic compilation from byte array
    if((has("reflection.assembly") || has("system.reflection.assembly") || has("assembly]::load") || has("assembly.load")) &&
       (has("compileassemblyfromsource") || has("readallbytes") || has("downloaddata")))
        return "In-memory .NET assembly load / C# dynamic compilation detected";

    // 9. LOLBin Remote Injection: mavinject
    if (has("mavinject") && (has("injectrunning") || has("/injectrunning") || has("inject")))
        return "LOLBin Remote Injection: mavinject executing remote injection into target process";

    // 10. LOLBin Script Proxy: SyncAppvPublishingServer
    if (has("syncappvpublishingserver") && (has("powershell") || has("iex") || has("downloadstring") || has("exec") || has(";")))
        return "LOLBin Script Proxy: SyncAppvPublishingServer proxying command execution";

    // 11. LOLBin Scriptlet Execution: pubprn.vbs
    if (has("pubprn") && has("script:"))
        return "LOLBin Scriptlet Execution: pubprn.vbs proxying scriptlet payload";

    // 12. LOLBin Execution Proxy: pcalua.exe
    if (has("pcalua") && has("-a"))
        return "LOLBin Execution Proxy: pcalua executing external payload or script";

    // 13. LOLBin Transfer / Decode: certutil
    if (has("certutil") && (has("-decode") || has("/decode") || has("-urlcache") || has("/urlcache") || has("-verifyctl") || has("/verifyctl")))
        return "LOLBin Transfer/Decode: certutil downloading or decoding disguised payload";

    // 14. LOLBin Background Download: bitsadmin
    if (has("bitsadmin") && (has("/transfer") || has("/addfile") || has("/resume")))
        return "LOLBin Download Cradle: bitsadmin background payload transfer";

    // 15. LOLBin Process Proxy: WMIC process create
    if (has("wmic") && has("process") && has("create"))
        return "LOLBin Process Proxy: WMIC process execution proxy";

    // 16. LOLBin JVM Agent Injection: jcmd
    if (has("jcmd") && (has("jvmti.agent_load") || has("agent_load") || has("managementagent")))
        return "LOLBin JVM Injection: jcmd dynamic JVMTI agent loading";

    // 17. LOLBin Scriptlet Execution: regsvr32 Squiblydoo
    if (has("regsvr32") && (has("scrobj.dll") || has("/i:http") || has("/i:https") || has("/i:ftp")))
        return "LOLBin Scriptlet Execution: regsvr32 Squiblydoo execution via scrobj.dll";

    // 18. LOLBin Protocol/Scriptlet Execution: rundll32
    if (has("rundll32") && (has("url.dll,fileprotocolhandler") || has("javascript:") || has("mshtml,runhtmlapplication")))
        return "LOLBin Protocol/Scriptlet Execution: rundll32 proxy execution";

    // 19. Alternate Data Stream (ADS) Execution
    if (has(".png:") || has(".jpg:") || has(".txt:") || has(".dat:") || has(".bin:") || has(".tmp:") || has(".ico:") || has(".log:"))
        return "Alternate Data Stream (ADS) Execution: payload invoked from hidden NTFS stream";

    // 20. JVM Dynamic Attach API invocation
    if ((has("virtualmachine") || has("tools.jar") || has("jdk.attach") || has("sun.tools.attach")) &&
        has("attach") && (has("loadagent") || has("agent") || has("pid")))
        return "JVM Dynamic Attach API: Dynamic Java agent attachment detected";

    // 21. In-memory bytecode decryption / reflection
    if (has("byte[]") && (has("xor") || has("aes") || has("des")) && (has("defineclass") || has("loadclass")))
        return "Fileless Bytecode Decryption: In-memory dynamic class definition";

    return {};
}
void CheckFilelessEvents(ScanSummary& summary,const std::atomic<bool>& cancel);
}
