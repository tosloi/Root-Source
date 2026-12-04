"""Release provenance policy. A build receipt is not remote attestation."""
import hashlib
import json
from pathlib import Path

REQUIRED_FUNCTIONS = {"protection::Healthy", "protection::VerifyNow", "protection::VerifyBuildSignature", "scanner::ReviewNativeMemory", "scanner::CollectNativeObservations", "scanner::RunDllForensics", "scanner::ReviewActiveMsbuildProject", "scanner::RunSystemForensicsCore", "scanner::RetainKnownClientMemoryObservation", "scanner::AppendJvmLaunchArchive", "scanner::RunAdvancedDetections", "scanner::BuildClientSignatureGroups", "scanner::ReviewExecutorArchiveCohort", "scanner::ReviewPayloadHostFile", "scanner::mod_review::Analyzer::Archive", "scanner::mod_review::Analyzer::Finding", "scanner::ReviewObservedNativeLoaderChunk", "scanner::RecordModuleSnapshotChanges", "scanner::CheckMemoryInjections", "scanner::CheckModuleChanges", "scanner::FilelessIndicator", "scanner::ReviewNativeThreadEntries", "scanner::ReviewImageCallbackRoutes", "scanner::ReviewMappedImages", "scanner::history_review::Registry", "scanner::history_review::EventLogs", "report::DescribeFinding", "scanner::RecordNativeInstruction", "scanner::RecordThreadMemoryObservation", "scanner::MemoryScanner::Worker", "scanner::FilterInformationalMemoryObservation", "scanner::ReviewModFile", "scanner::jvm_review::Jni", "scanner::jvm_review::ReviewJniTableCandidate", "scanner::jvm_review::Metadata", "scanner::CheckModuleExports", "scanner::VoraClassEvidence", "scanner::RecordJournalContext", "scanner::history_review::Prefetch", "scanner::history_review::HiveHistory", "scanner::history_review::AccountsAndFat", "scanner::history_review::FatDrives", "scanner::history_review::Recycle", "scanner::history_review::Services", "scanner::history::MinecraftNames", "scanner::history::DiscordReferences", "scanner::ReviewJavaArgumentPolicy", "scanner::CollectJvmLaunchInputs", "scanner::JvmAdditionalInjectionReviews", "scanner::JvmMethodCapabilityReviews", "scanner::mod_review::Analyzer::ReviewEncodedLiteral", "scanner::ReviewWindowEvidence", "scanner::RecordUnlistedImage", "scanner::CheckRemoteThreadEvents", "scanner::CheckInjectionChainEvents", "scanner::ReviewSupportingHistory", "scanner::ReviewMainImageIdentity", "scanner::trust_review::Review", "scanner::ReviewImageCodeAt", "scanner::history::RegistryValueDeleted", "scanner::history::ParseHive", 'scanner::EnumerateMinecraftProcesses', 'scanner::DiscoverOpenJars', 'scanner::StartupAgents', 'scanner::ReadLocalArchive', 'scanner::JvmLaunchArchiveReview::archivePath', 'scanner::JvmLaunchArchiveReview::add', 'scanner::DiscoverModPaths', 'scanner::ScanMods', 'scanner::IdentifyExecutorComponent', 'scanner::JvmInvocationRoles', 'scanner::RouteExecutorClassBytes', 'scanner::HasExecutorAgentEntries', 'scanner::RecordValidatedJavaWriter', 'scanner::ReviewInlineJavaStagerText', 'scanner::ReviewLocalhostStagerText', 'scanner::dll_review::IsKnownBenignExtractedNative', 'scanner::jvm_startup_review::Agents', 'scanner::ReviewRunningPayloadHosts', 'scanner::ReviewRunningProcessTrust', 'scanner::ReadJavaWildcardArchives', 'scanner::SelectOrderedJavaClassPath', 'scanner::ScanUsnVolume', 'scanner::ScanUsnJournal', 'scanner::dll_review::IsJdkOrJreModule', 'scanner::dll_review::IsSideloadableSystemDllName', 'scanner::InspectDllBackingIdentity', 'scanner::CheckFilelessEvents', 'scanner::CheckProcessAccessEvents', 'scanner::jvm_startup_review::Objects', 'scanner::ReviewCallbackRoutes', 'scanner::ReadJvmCodeCacheBounds', 'scanner::trust_review::ReviewShadowModuleSelection', 'scanner::InspectMsbuildProject', 'protection::integrity_state::InitializeLocked', 'scanner::CorrelateInjectionEvents', 'scanner::CorrelatedRemoteThread', 'scanner::SpecificModuleIndicator', 'scanner::dll_review::HasCheatNamingPattern', 'scanner::dll_review::IsKnownSystemOrDriverDll'}

def validate_protected_candidate(executable, receipt_path, expected_sources):
    executable, receipt_path = Path(executable), Path(receipt_path)
    if not executable.is_file() or not receipt_path.is_file():
        raise ValueError("Protected executable and protection receipt are required")
    if receipt_path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError("Protection receipt exceeds the size limit")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    if executable.stat().st_size > 40 * 1024 * 1024:
        raise ValueError("Protected executable exceeds the 40 MiB size budget")
    if receipt.get("profile_version") != 37 or receipt.get("fixture") is not False:
        raise ValueError("A production protection profile v37 is required")
    if receipt.get("debugger_blocking_enabled") is not True or receipt.get("debugger_blocking_scope") != "user_mode_startup_and_integrity_checks" or receipt.get("windows_debugger_guard") is not True:
        raise ValueError("User-mode debugger blocking must be enabled")
    if receipt.get("kernel_debugger_blocking") is not False or receipt.get("virtual_machine_blocking") is not False:
        raise ValueError("Only the authorized user-mode debugger policy is allowed")
    if receipt.get("source_executable") != "Root.exe" or receipt.get("runtime_validation_argument") != "--verify-integrity":
        raise ValueError("The protected production scanner and its integrity gate are required")
    if receipt.get("status") not in {"integrity_passed_ui_validation_required", "validated"}:
        raise ValueError("Protection did not complete successfully")
    if receipt.get("integrity_exit_code") != 0:
        raise ValueError("Protected integrity validation failed")
    if receipt.get("candidate_sha256") != hashlib.sha256(executable.read_bytes()).hexdigest():
        raise ValueError("Protected executable hash does not match its receipt")
    if receipt.get("scanner_source_hashes") != expected_sources:
        raise ValueError("Protected executable was built against different source inputs")
    if receipt.get("virtualization_binary_transform_verified") is not True or receipt.get("string_spot_check_verified") is not True:
        raise ValueError("Binary transformation and string checks must pass")
    raw_count=receipt.get("raw_rule_string_count")
    if receipt.get("raw_rule_strings_verified") is not True or type(raw_count) is not int or raw_count<=0:
        raise ValueError("Raw rule data must survive protection without SDK literal aliasing")
    if not REQUIRED_FUNCTIONS.issubset(set(receipt.get("verified_function_transforms", []))):
        raise ValueError("Required protection scopes were not verified")
    modes=receipt.get("compilation_modes", {})
    if any(modes.get(name)!=("Virtualization" if name.startswith("protection::") else "Mutation") for name in REQUIRED_FUNCTIONS):
        raise ValueError("Required compilation modes do not match the production profile")
    if receipt.get("ui_asset_protection_enabled") is not True or receipt.get("ui_asset_binary_check_verified") is not True:
        raise ValueError("UI asset encryption and binary checks must pass")
    resources=receipt.get("protected_ui_asset_inputs", {})
    for name in ("src/report/report.html", "assets/webui/index.html", "assets/webui/styles.css", "assets/webui/native.css", "assets/webui/app.js"):
        if name not in expected_sources or resources.get(name) != expected_sources[name]:
            raise ValueError("UI resource input hashes do not match the protected source")
    strings = receipt.get("encrypted_string_objects")
    if type(strings) is not int or strings <= 0:
        raise ValueError("Encrypted catalog string coverage is missing")
    return receipt
