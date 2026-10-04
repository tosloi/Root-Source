from pathlib import Path
p=Path('src/scanner/MemoryScanner.cpp');s=p.read_text();s=s.replace('#include "scanner/MemoryScanner.hpp"','#include "scanner/MemoryScanner.hpp"\n#include "scanner/SignatureMatcher.hpp"')
s=s.replace('    // Strings of JVMInjections go here // Example: "-XX:+EnableDynamicAgentLoading"','    "-javaagent:", "-agentlib:", "-agentpath:"')
s=s.replace('    // like this { "Argon Client", { "dev/lvstrng/argon/", "another-string-if-needed-for-better-detection" }},\n    // same goes for ofuscators','''    { "Meteor client class signature", { "meteordevelopment/meteorclient/MeteorClient", "meteordevelopment.meteorclient.MeteorClient" } },
    { "Wurst client class signature", { "net/wurstclient/WurstClient", "net.wurstclient.WurstClient" } }''')
# Remove unused normalization/old matcher so one matcher defines the behavior.
a=s.index('using HitFn =');b=s.index('namespace {',a);s=s[:a]+s[b:]
a=s.index('std::string NormalizeFullwidthUnicode');b=s.index('const std::vector<std::string> kRedDetections',a);s=s[:a]+s[b:]
# Remote Unicode bound and fully read checks.
s=s.replace('|| !us.Buffer || us.Length == 0)','|| br != sizeof(us) || !us.Buffer || us.Length == 0 || us.Length > 32766 || us.Length % 2)')
s=s.replace('if (!ReadProcessMemory(process, us.Buffer, w.data(), us.Length, &br))','if (!ReadProcessMemory(process, us.Buffer, w.data(), us.Length, &br) || br != us.Length)')
s=s.replace('static std::string ReadJvmCommandLine(HANDLE process) {','static std::string ReadJvmCommandLine(HANDLE process) {\n    BOOL wow64=FALSE;\n    if (!IsWow64Process(process,&wow64) || wow64) return {};')
a=s.index('    PVOID envPtr =');b=s.index('    return result;',a);s=s[:a]+s[b:]
# Remove unfounded process-memory == DNS-cache/tampering and unused fullwidth claims.
a=s.index('    for (const auto& sig : kDNSCacheDetections)');b=s.index('    struct MemoryRegion',a);s=s[:a]+s[b:]
s=s.replace(' && info.Type == MEM_PRIVATE','')
s=s.replace('            regions.push_back({reinterpret_cast<uintptr_t>(info.BaseAddress), info.RegionSize});','''            const auto base=reinterpret_cast<uintptr_t>(info.BaseAddress);
            if(!regions.empty() && regions.back().baseAddress+regions.back().size==base)
                regions.back().size+=info.RegionSize;
            else regions.push_back({base, info.RegionSize});''')
s=s.replace('        addr += info.RegionSize;','''        const auto next=reinterpret_cast<uintptr_t>(info.BaseAddress)+info.RegionSize;
        if(next<=addr) break;
        addr=next;''')
s=s.replace('        m_progress.store(1.0f);\n        m_running.store(false);','        m_lastError="No readable process memory was available.";\n        m_running.store(false);',1)
a=s.index('    AhoCorasick ac;');b=s.index('    m_stage.store(Stage::Reading);',a)
s=s[:a]+'''    SignatureMatcher matcher;
    for(size_t i=0;i<compiled.size();++i) matcher.AddAsciiAndUtf16(compiled[i].lowered,static_cast<int>(i));
    matcher.Build();
    std::atomic<size_t> nextRegion{0},readBytes{0},skippedBytes{0};
    auto scanRegion = [&](int threadId) {
        auto& localSummary=threadSummaries[threadId];
        std::vector<char> buffer(config.chunkSize);
        size_t index;
        while((index=nextRegion.fetch_add(1))<regions.size() && !m_cancel.load()) {
            const auto& region=regions[index];
            uintptr_t position=region.baseAddress;
            size_t remaining=region.size;
            std::string tail;
            bool pageMode=false;
            while(remaining && !m_cancel.load()) {
                const size_t pageRemaining=si.dwPageSize-(position%si.dwPageSize);
                const size_t requested=std::min(remaining,pageMode?pageRemaining:config.chunkSize);
                SIZE_T actual=0;
                const BOOL ok=ReadProcessMemory(process,reinterpret_cast<LPCVOID>(position),buffer.data(),requested,&actual);
                size_t advance=0;
                if(actual) {
                    std::string input=tail; input.append(buffer.data(),actual);
                    const uintptr_t inputBase=position-tail.size();
                    matcher.Search(input,tail.size(),[&](int id,size_t offset) {
                        RegisterDetection(localSummary,compiled[id].original,
                            compiled[id].severity,inputBase+offset,region.baseAddress);
                    });
                    tail=input.substr(input.size()-std::min(input.size(),matcher.maxLength-1));
                    advance=actual;readBytes.fetch_add(actual);
                    pageMode=!ok;
                } else if(!pageMode && requested>pageRemaining) {
                    pageMode=true;continue; // Retry the failed large span page by page.
                } else {
                    advance=std::min(remaining,pageRemaining);
                    skippedBytes.fetch_add(advance);tail.clear();pageMode=true;
                }
                position+=advance;remaining-=advance;
                doneBytes.fetch_add(static_cast<double>(advance));
                m_progress.store(static_cast<float>(std::clamp(doneBytes.load()/totalBytes*.95,0.0,.95)));
            }
        }
    };

''' +s[b:]
# Counts calculated after all stages, service observations not findings.
a=s.index('    for (const auto& d : finalSummary.detections)');b=s.index('    {\n        m_stage.store(Stage::Jvm);',a);s=s[:a]+s[b:]
s=s.replace('                    RegisterDetection(finalSummary, sig, Severity::Warning, 0, 0);','                    RegisterDetection(finalSummary, "Java agent option present: " + sig + " (may be legitimate)", Severity::Warning, 0, 0);')
s=s.replace('        }\n    }\n\n    m_stage.store(Stage::Services);','''        } else finalSummary.notes.push_back("Java launch settings unavailable; this check was not completed.");
    }

    m_stage.store(Stage::Services);''')
s=s.replace('        RegisterDetection(finalSummary, issue + " (System Integrity)", Severity::Suspicious, 0, 0);','        finalSummary.notes.push_back(issue + "; service state alone is not evidence of tampering.");')
s=s.replace('    m_stage.store(Stage::Finished);','''    finalSummary.bytesPlanned=static_cast<size_t>(totalBytes);
    finalSummary.bytesRead=readBytes.load();
    finalSummary.bytesSkipped=skippedBytes.load();
    finalSummary.signatureCount=compiled.size();
    if(skippedBytes.load()) finalSummary.notes.push_back("Some memory pages were unreadable; results cover only bytes successfully read.");
    finalSummary.notes.push_back("Signature coverage: Meteor and Wurst class names; other clients and renamed classes may not match.");
    if(m_cancel.load()) m_lastError="Scan cancelled before completion.";
    else if(!readBytes.load()) m_lastError="No process memory could be read.";
    else if(WaitForSingleObject(process,0)==WAIT_OBJECT_0) m_lastError="Minecraft exited before the scan completed.";
    finalSummary.detectCount=finalSummary.warningCount=finalSummary.suspiciousCount=0;
    for(const auto& d:finalSummary.detections) {
        if(d.severity==Severity::Detect)finalSummary.detectCount+=d.hits;
        else if(d.severity==Severity::Warning)finalSummary.warningCount+=d.hits;
        else finalSummary.suspiciousCount+=d.hits;
    }
    m_stage.store(Stage::Finished);''')
s=s.replace('PROCESS_VM_READ | PROCESS_QUERY_INFORMATION','PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE')
s=s.replace('if (d.message == key) {','if (d.message == key && d.severity == severity) {')
s=s.replace('            d.hitAddresses.push_back(address);','            if(d.hitAddresses.size()<256) d.hitAddresses.push_back(address);')
s=s.replace('        return stoppedServices;\n    }','        stoppedServices.push_back("Windows service checks unavailable (access denied)");\n        return stoppedServices;\n    }')
s=s.replace('            stoppedServices.push_back(serviceName + " (Service Not Found)");','            stoppedServices.push_back(serviceName + (GetLastError()==ERROR_SERVICE_DOES_NOT_EXIST?" (Service not installed)":" (Service status unavailable)"));')
p.write_text(s)
