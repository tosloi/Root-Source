-- Root size-balanced protection profile v37. User-mode debugger blocking and integrity guard.
function OnBeforeCompilation()
    if ProjectOption.CheckDebugger==nil then error("Compiler debugger-detection API unavailable") end
    local options=ProjectOption.MemoryProtection+ProjectOption.CheckDebugger
    vmprotect.core():setOptions(options)
    if vmprotect.core():options()~=options then error("Required debugger-blocking options were not applied") end
    print("ROOT_DEBUGGER_BLOCKING 1")
    print("ROOT_PROJECT_OPTIONS "..tostring(options))
    print("ROOT_UI_ASSET_PROTECTION 1")
    local arch = vmprotect.core():outputArchitecture()
    local maps = arch:mapFunctions()
    if CompilationType.Virtualization==nil or CompilationType.Mutation==nil then error("Compiler Virtualization API unavailable") end
    local targets = {
        {prefix="protection::Healthy(", found=false, required=true},
        {prefix="protection::VerifyNow(", found=false, required=true},
        {prefix="protection::VerifyBuildSignature(", found=false, required=true},
        {prefix="scanner::ReviewNativeMemory(", found=false, required=false},
        {prefix="scanner::CollectNativeObservations(", found=false, required=false},
        {prefix="scanner::RunDllForensics(", found=false, required=false},
        {prefix="scanner::ReviewActiveMsbuildProject(", found=false, required=false},
        {prefix="scanner::RunSystemForensicsCore(", found=false, required=false},
        {prefix="scanner::RetainKnownClientMemoryObservation(", found=false, required=false},
        {prefix="scanner::AppendJvmLaunchArchive(", found=false, required=false},
        {prefix="scanner::RunAdvancedDetections(", found=false, required=false},
        {prefix="scanner::BuildClientSignatureGroups(", found=false, required=false},
        {prefix="scanner::ReviewExecutorArchiveCohort(", found=false, required=false},
        {prefix="scanner::ReviewPayloadHostFile(", found=false, required=false},
        {prefix="scanner::mod_review::Analyzer::Archive(", found=false, required=false},
        {prefix="scanner::mod_review::Analyzer::Finding(", found=false, required=false},
        {prefix="scanner::ReviewObservedNativeLoaderChunk(", found=false, required=false},
        {prefix="scanner::RecordModuleSnapshotChanges(", found=false, required=false},
        {prefix="scanner::CheckMemoryInjections(", found=false, required=false},
        {prefix="scanner::CheckModuleChanges(", found=false, required=false},
        {prefix="scanner::FilelessIndicator(", found=false, required=false},
        {prefix="scanner::ReviewNativeThreadEntries(", found=false, required=false},
        {prefix="scanner::ReviewImageCallbackRoutes(", found=false, required=false},
        {prefix="scanner::ReviewMappedImages(", found=false, required=false},
        {prefix="scanner::history_review::Registry(", found=false, required=false},
        {prefix="scanner::history_review::EventLogs(", found=false, required=false},
        {prefix="report::DescribeFinding(", found=false, required=false},
        {prefix="scanner::RecordNativeInstruction(", found=false, required=false},
        {prefix="scanner::RecordThreadMemoryObservation(", found=false, required=false},
        {prefix="scanner::MemoryScanner::Worker(", found=false, required=false},
        {prefix="scanner::FilterInformationalMemoryObservation(", found=false, required=false},
        {prefix="scanner::ReviewModFile(", found=false, required=false},
        {prefix="scanner::jvm_review::Jni(", found=false, required=false},
        {prefix="scanner::jvm_review::Metadata(", found=false, required=false},
        {prefix="scanner::CheckModuleExports(", found=false, required=false},
        {prefix="scanner::jvm_review::ReviewJniTableCandidate(", found=false, required=false},
        {prefix="scanner::VoraClassEvidence(", found=false, required=false},
        {prefix="scanner::RecordJournalContext(", found=false, required=false},
        {prefix="scanner::history_review::Prefetch(", found=false, required=false},
        {prefix="scanner::history_review::HiveHistory(", found=false, required=false},
        {prefix="scanner::history_review::AccountsAndFat(", found=false, required=false},
        {prefix="scanner::history_review::FatDrives(", found=false, required=false},
        {prefix="scanner::history_review::Recycle(", found=false, required=false},
        {prefix="scanner::history_review::Services(", found=false, required=false},
        {prefix="scanner::history::MinecraftNames(", found=false, required=false},
        {prefix="scanner::history::DiscordReferences(", found=false, required=false},
        {prefix="scanner::ReviewJavaArgumentPolicy(", found=false, required=false},
        {prefix="scanner::CollectJvmLaunchInputs(", found=false, required=false},
        {prefix="scanner::JvmAdditionalInjectionReviews(", found=false, required=false},
        {prefix="scanner::JvmMethodCapabilityReviews(", found=false, required=false},
        {prefix="scanner::mod_review::Analyzer::ReviewEncodedLiteral(", found=false, required=false},
        {prefix="scanner::ReviewWindowEvidence(", found=false, required=false},
        {prefix="scanner::RecordUnlistedImage(", found=false, required=false},
        {prefix="scanner::CheckRemoteThreadEvents(", found=false, required=false},
        {prefix="scanner::CheckInjectionChainEvents(", found=false, required=false},
        {prefix="scanner::ReviewSupportingHistory(", found=false, required=false},
        {prefix="scanner::ReviewMainImageIdentity(", found=false, required=false},
        {prefix="scanner::trust_review::Review(", found=false, required=false},
        {prefix="scanner::ReviewImageCodeAt(", found=false, required=false},
        {prefix="scanner::history::RegistryValueDeleted(", found=false, required=false},
        {prefix="scanner::history::ParseHive(", found=false, required=false},
        {prefix="scanner::EnumerateMinecraftProcesses(", found=false, required=false},
        {prefix="scanner::DiscoverOpenJars(", found=false, required=false},
        {prefix="scanner::StartupAgents(", found=false, required=false},
        {prefix="scanner::ReadLocalArchive(", found=false, required=false},
        {prefix="scanner::JvmLaunchArchiveReview::archivePath(", found=false, required=false},
        {prefix="scanner::JvmLaunchArchiveReview::add(", found=false, required=false},
        {prefix="scanner::DiscoverModPaths(", found=false, required=false},
        {prefix="scanner::ScanMods(", found=false, required=false},
        {prefix="scanner::IdentifyExecutorComponent(", found=false, required=false},
        {prefix="scanner::JvmInvocationRoles(", found=false, required=false},
        {prefix="scanner::RouteExecutorClassBytes(", found=false, required=false},
        {prefix="scanner::HasExecutorAgentEntries(", found=false, required=false},
        {prefix="scanner::RecordValidatedJavaWriter(", found=false, required=false},
        {prefix="scanner::ReviewInlineJavaStagerText(", found=false, required=false},
        {prefix="scanner::ReviewLocalhostStagerText(", found=false, required=false},
        {prefix="scanner::dll_review::IsKnownBenignExtractedNative(", found=false, required=false},
        {prefix="scanner::jvm_startup_review::Agents(", found=false, required=false},
        {prefix="scanner::ReviewRunningPayloadHosts(", found=false, required=false},
        {prefix="scanner::ReviewRunningProcessTrust(", found=false, required=false},
        {prefix="scanner::ReadJavaWildcardArchives(", found=false, required=false},
        {prefix="scanner::SelectOrderedJavaClassPath(", found=false, required=false},
        {prefix="scanner::ScanUsnVolume(", found=false, required=false},
        {prefix="scanner::ScanUsnJournal(", found=false, required=false},
        {prefix="scanner::dll_review::IsJdkOrJreModule(", found=false, required=false},
        {prefix="scanner::dll_review::IsSideloadableSystemDllName(", found=false, required=false},
        {prefix="scanner::InspectDllBackingIdentity(", found=false, required=false},
        {prefix="scanner::CheckFilelessEvents(", found=false, required=false},
        {prefix="scanner::CheckProcessAccessEvents(", found=false, required=false},
        {prefix="scanner::jvm_startup_review::Objects(", found=false, required=false},
        {prefix="scanner::ReviewCallbackRoutes(", found=false, required=false},
        {prefix="scanner::ReadJvmCodeCacheBounds(", found=false, required=false},
        {prefix="scanner::trust_review::ReviewShadowModuleSelection(", found=false, required=false},
        {prefix="scanner::InspectMsbuildProject(", found=false, required=false},
        {prefix="scanner::CorrelateInjectionEvents(", found=false, required=false},
        {prefix="scanner::CorrelatedRemoteThread(", found=false, required=false},
        {prefix="scanner::SpecificModuleIndicator(", found=false, required=false},
        {prefix="scanner::dll_review::HasCheatNamingPattern(", found=false, required=false},
        {prefix="scanner::dll_review::IsKnownSystemOrDriverDll(", found=false, required=false},
        {prefix="protection::integrity_state::InitializeLocked(", found=false, required=true}
    }
    for i=1,maps:count() do
        local f=maps:item(i)
        for _, target in ipairs(targets) do
            if string.sub(f:name(),1,string.len(target.prefix))==target.prefix and not target.found then
                local mode=target.required and CompilationType.Virtualization or CompilationType.Mutation
                local selected=arch:functions():addByAddress(f:address(), mode)
                selected:setNeedCompile(true)
                target.found=true
                print((target.required and "ROOT_VIRTUALIZATION " or "ROOT_MUTATION ")..f:name())
            end
        end
    end
    -- Fixtures can omit scanner components; Python requires production scopes.
    -- The production scanner
    -- function for production candidates and independently checks changed bytes.
    for _, target in ipairs(targets) do
        if target.required and not target.found then error("Required private map function missing: "..target.prefix) end
    end
    local strings=0
    local functions=arch:functions()
    for i=1,functions:count() do
        if functions:item(i):type()==ObjectType.String then
            functions:item(i):setNeedCompile(true)
            strings=strings+1
        end
    end
    if strings==0 then error("SDK string protection markers missing") end
    print("ROOT_ENCRYPTED_STRINGS "..strings)
    print("ROOT_PROTECTION_PROFILE 37")
end
