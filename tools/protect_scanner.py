"""Optional VMProtect IP-protection pipeline; never overwrites the normal release.
Requires an installed licensed VMProtect compiler. Does not change AV settings.
"""
import argparse
import ast
import hashlib
import json
import re
import subprocess
import struct
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MAX_PROTECTED_BYTES = 40 * 1024 * 1024  # Size budget, including the integrity seal.

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(args, timeout=180, cwd=None):
    result = subprocess.run([str(a) for a in args], capture_output=True,
                            text=True, errors="replace", timeout=timeout, cwd=cwd)
    # Compiler licensing details are private and not needed in build logs.
    output = "\n".join(line for line in (result.stdout + result.stderr).splitlines()
                       if "Registered to:" not in line)
    return result.returncode, output

def map_function_address(symbols, namespace, name):
    # Match the complete MAP symbol token, not an embedded enclosing-function
    # name inside a lambda/catch funclet's mangled symbol.
    pattern = (r"(?m)^\s*[0-9A-Fa-f]+:[0-9A-Fa-f]+\s+\?" + re.escape(name) +
               "@" + re.escape(namespace) + r"@@\S+\s+([0-9A-Fa-f]+)\s+f(?:\s|$)")
    matches = re.findall(pattern, symbols)
    if len(matches) != 1:
        raise RuntimeError("Required unique private function symbol missing or ambiguous: " + name)
    return int(matches[0], 16)



def verify_raw_rule_strings(before, after, symbols):
    """Post-link SDK encryption must preserve unmarked runtime rule strings."""
    source = (ROOT / "src/scanner/AdvancedDetections.cpp").read_text(encoding="utf-8")
    marker = "static const char* const kCheatClassTokens[]"
    if source.count(marker) != 1:
        raise RuntimeError("Required raw-rule source table is missing or ambiguous")
    body = source.split(marker, 1)[1].split("};", 1)[0]
    expected = [ast.literal_eval(value).encode("utf-8") for value in re.findall(r'"(?:\\.|[^"\\])*"', body)]
    if not expected or len(expected) > 4096 or any(not value or b"\0" in value for value in expected):
        raise RuntimeError("Invalid source raw-rule strings")
    addresses = []
    for line in symbols.splitlines():
        words = line.split()
        if len(words) >= 3 and words[1].startswith("?kCheatClassTokens@") and "??RunAdvancedDetections@scanner@@" in words[1]:
            addresses.append(int(words[2], 16))
    if len(addresses) != 1:
        raise RuntimeError("Required unique raw-rule table identity missing")
    def values(raw):
        if raw[:2] != b"MZ": raise RuntimeError("Expected native PE input")
        pe = struct.unpack_from("<I", raw, 60)[0]
        if raw[pe:pe+4] != b"PE\0\0" or struct.unpack_from("<H", raw, pe+24)[0] != 0x20b:
            raise RuntimeError("Expected PE32+ raw-rule image")
        base = struct.unpack_from("<Q", raw, pe+48)[0]
        count = struct.unpack_from("<H", raw, pe+6)[0]
        def offset(rva, length):
            for index in range(count):
                _, va, size, position = struct.unpack_from("<IIII", raw, pe+264+40*index+8)
                if va <= rva and rva-va+length <= size and position+rva-va+length <= len(raw):
                    return position+rva-va
            raise RuntimeError("Raw-rule data is not file backed")
        start = offset(addresses[0]-base, len(expected)*8)
        result = []
        for index in range(len(expected)):
            pointer = struct.unpack_from("<Q", raw, start+8*index)[0]
            position = offset(pointer-base, 1)
            end = raw.find(b"\0", position, min(position+512, len(raw)))
            if end < 0: raise RuntimeError("Unterminated raw-rule string")
            offset(pointer-base, end-position+1)
            result.append(raw[position:end])
        return result
    if values(before) != expected:
        raise RuntimeError("Compiled raw-rule inputs do not match source")
    if values(after) != expected:
        raise RuntimeError("Protection corrupted raw rule strings; encrypted/plain literal storage must not alias")
    return {"entries": len(expected), "sha256": hashlib.sha256(b"\0".join(expected)).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--header", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fixture", action="store_true", help="Validate a console fixture without GUI")
    parser.add_argument("--validation-arg", default="--verify-integrity", help="Argument for an owned validation runner")
    parser.add_argument("--validation-cwd", type=Path, help="Owned isolated working directory for console fixtures")
    args = parser.parse_args()
    if args.validation_cwd and (not args.fixture or not args.validation_cwd.resolve().is_relative_to(ROOT / "output")):
        parser.error("Validation cwd must be an owned fixture directory under workspace output")
    from package_scanner import source_hashes
    initial_sources = source_hashes()
    source, target = args.input.resolve(), args.output.resolve()
    if source == target or target == (ROOT / "release/Root.exe").resolve():
        parser.error("Use a separate private output; never overwrite the release")
    for item in (args.compiler, source, args.header, source.with_suffix(".map")):
        if not item.is_file():
            parser.error("Required build input missing: " + str(item))
    code, message = run([sys.executable, ROOT / "tools/sign_integrity.py",
                         "--verify", source, "--header", args.header.resolve()])
    if code:
        raise RuntimeError("Input seal verification failed: " + message)
    target.parent.mkdir(parents=True, exist_ok=True)
    project = target.with_suffix(".vmp")
    document = ET.Element("Document")
    protection = ET.SubElement(document, "Protection", InputFileName=str(source), Options="4096")
    ET.SubElement(protection, "Procedures")
    ET.SubElement(document, "DLLBox")
    ET.SubElement(document, "Script")
    ET.ElementTree(document).write(project, encoding="utf-8", xml_declaration=True)
    report = {"status": "building", "source_sha256": digest(source),
              "profile": "SDK strings, SDK-encrypted UI assets and four virtualized integrity scopes and lighter mutation for detection scopes (size-balanced; no Ultra expansion) with isolated SDK literal storage",
              "profile_version": 37, "fixture": args.fixture,
              "source_executable": source.name, "runtime_validation_argument": args.validation_arg,
              "scanner_source_hashes": initial_sources,
              "packing": False, "import_protection": False,
              "debugger_blocking_enabled": False, "debugger_blocking_scope": "user_mode_startup_and_integrity_checks",
              "windows_debugger_guard": True,
              "kernel_debugger_blocking": False, "virtual_machine_blocking": False,
              "antivirus_clearance": "not_tested"}
    receipt = target.with_suffix(".protection.json")
    try:
        code, output = run([args.compiler.resolve(), source, target, "-pf", project,
                            "-sf", ROOT / "tools/vmprotect-root.lua"])
        target.with_suffix(".compiler.log").write_text(output, encoding="utf-8")
        if code:
            raise RuntimeError("VMProtect compilation failed; see private compiler log")
        options = re.search(r"ROOT_PROJECT_OPTIONS (\d+)", output)
        if "ROOT_DEBUGGER_BLOCKING 1" not in output or options is None:
            raise RuntimeError("Compiler did not confirm required startup debugger blocking")
        report["debugger_blocking_enabled"] = True
        report["compiler_project_options"] = int(options[1])
        count = re.search(r"ROOT_ENCRYPTED_STRINGS (\d+)", output)
        virtualized = re.findall(r"ROOT_VIRTUALIZATION (.+)", output)
        mutations = re.findall(r"ROOT_MUTATION (.+)", output)
        required = ["protection::Healthy(", "protection::VerifyNow(", "protection::VerifyBuildSignature(", "protection::integrity_state::InitializeLocked("]
        if not args.fixture or source.stem == "ScanProcess": required.extend(["scanner::ReviewNativeMemory(", "scanner::CollectNativeObservations(", "scanner::RunDllForensics(", "scanner::ReviewActiveMsbuildProject(", "scanner::RunSystemForensicsCore(", "scanner::RetainKnownClientMemoryObservation(", "scanner::AppendJvmLaunchArchive(", "scanner::RunAdvancedDetections(", "scanner::BuildClientSignatureGroups(", "scanner::ReviewExecutorArchiveCohort(", "scanner::ReviewPayloadHostFile(", "scanner::mod_review::Analyzer::Archive(", "scanner::mod_review::Analyzer::Finding(", "scanner::ReviewObservedNativeLoaderChunk(", "scanner::RecordModuleSnapshotChanges(", "scanner::CheckMemoryInjections(", "scanner::CheckModuleChanges(", "scanner::FilelessIndicator(", "scanner::ReviewNativeThreadEntries(", "scanner::ReviewImageCallbackRoutes(", "scanner::ReviewMappedImages(", "scanner::history_review::Registry(", "scanner::history_review::EventLogs(", "report::DescribeFinding(", "scanner::RecordNativeInstruction(", "scanner::RecordThreadMemoryObservation(", "scanner::MemoryScanner::Worker(", "scanner::FilterInformationalMemoryObservation(", "scanner::ReviewModFile(", "scanner::jvm_review::Jni(", "scanner::jvm_review::ReviewJniTableCandidate(", "scanner::jvm_review::Metadata(", "scanner::CheckModuleExports(", "scanner::VoraClassEvidence(", "scanner::RecordJournalContext(", "scanner::history_review::Prefetch(", "scanner::history_review::HiveHistory(", "scanner::history_review::AccountsAndFat(", "scanner::history_review::FatDrives(", "scanner::history_review::Recycle(", "scanner::history_review::Services(", "scanner::history::MinecraftNames(", "scanner::history::DiscordReferences(", "scanner::ReviewJavaArgumentPolicy(", "scanner::CollectJvmLaunchInputs(", "scanner::JvmAdditionalInjectionReviews(", "scanner::JvmMethodCapabilityReviews(", "scanner::mod_review::Analyzer::ReviewEncodedLiteral(", "scanner::ReviewWindowEvidence(", "scanner::RecordUnlistedImage(", "scanner::CheckRemoteThreadEvents(", "scanner::CheckInjectionChainEvents(", "scanner::ReviewSupportingHistory(", "scanner::ReviewMainImageIdentity(", "scanner::trust_review::Review(", "scanner::ReviewImageCodeAt(", "scanner::history::RegistryValueDeleted(", "scanner::history::ParseHive(", 'scanner::EnumerateMinecraftProcesses(', 'scanner::DiscoverOpenJars(', 'scanner::StartupAgents(', 'scanner::ReadLocalArchive(', 'scanner::JvmLaunchArchiveReview::archivePath(', 'scanner::JvmLaunchArchiveReview::add(', 'scanner::DiscoverModPaths(', 'scanner::ScanMods(', 'scanner::IdentifyExecutorComponent(', 'scanner::JvmInvocationRoles(', 'scanner::RouteExecutorClassBytes(', 'scanner::HasExecutorAgentEntries(', 'scanner::RecordValidatedJavaWriter(', 'scanner::ReviewInlineJavaStagerText(', 'scanner::ReviewLocalhostStagerText(', 'scanner::dll_review::IsKnownBenignExtractedNative(', 'scanner::jvm_startup_review::Agents(', 'scanner::ReviewRunningPayloadHosts(', 'scanner::ReviewRunningProcessTrust(', 'scanner::ReadJavaWildcardArchives(', 'scanner::SelectOrderedJavaClassPath(', 'scanner::ScanUsnVolume(', 'scanner::ScanUsnJournal(', 'scanner::dll_review::IsJdkOrJreModule(', 'scanner::dll_review::IsSideloadableSystemDllName(', 'scanner::InspectDllBackingIdentity(', 'scanner::CheckFilelessEvents(', 'scanner::CheckProcessAccessEvents(', 'scanner::jvm_startup_review::Objects(', 'scanner::ReviewCallbackRoutes(', 'scanner::ReadJvmCodeCacheBounds(', 'scanner::trust_review::ReviewShadowModuleSelection(', 'scanner::InspectMsbuildProject(', 'scanner::CorrelateInjectionEvents(', 'scanner::CorrelatedRemoteThread(', 'scanner::SpecificModuleIndicator(', 'scanner::dll_review::HasCheatNamingPattern(', 'scanner::dll_review::IsKnownSystemOrDriverDll('])
        # ScanProcess takes an explicit PID and has no menu process-selection code.
        # This fixture-only exception cannot satisfy the production receipt policy.
        if args.fixture and source.stem == "ScanProcess":
            required.remove("scanner::EnumerateMinecraftProcesses(")
            report["omitted_ui_only_fixture_scope"] = "scanner::EnumerateMinecraftProcesses"
        if args.fixture and source.stem == "ModTests": required.extend(["scanner::ReviewExecutorArchiveCohort(", "scanner::mod_review::Analyzer::Archive(", "scanner::mod_review::Analyzer::Finding(", "scanner::ReviewModFile(", "scanner::VoraClassEvidence(", "scanner::mod_review::Analyzer::ReviewEncodedLiteral(", "scanner::JvmAdditionalInjectionReviews(", "scanner::JvmMethodCapabilityReviews("])
        if args.fixture and source.stem == "JvmRuntimeBoundaryTests": required.extend(["scanner::jvm_review::Jni(", "scanner::jvm_review::ReviewJniTableCandidate(", "scanner::jvm_review::Metadata("])
        if args.fixture and source.stem == "PrefetchRuntimeTests": required.extend(["scanner::RecordJournalContext(", "scanner::history_review::Prefetch("])
        if args.fixture and source.stem == "HistoryCollectorsTests": required.extend(["scanner::history::RegistryValueDeleted(", "scanner::history::ParseHive(", "scanner::history_review::HiveHistory(", "scanner::history_review::AccountsAndFat(", "scanner::history::MinecraftNames(", "scanner::history::DiscordReferences("])
        if args.fixture and source.stem == "InventoryProtectionTests": required.extend(["scanner::history_review::FatDrives(", "scanner::history_review::Recycle(", "scanner::history_review::Services("])
        if args.fixture and source.stem == "EncodedArchiveTests": required.extend(["scanner::mod_review::Analyzer::Archive(", "scanner::mod_review::Analyzer::ReviewEncodedLiteral("])
        if args.fixture and source.stem == "JvmCodeReviewTests": required.extend(["scanner::JvmAdditionalInjectionReviews(", "scanner::JvmMethodCapabilityReviews("])
        if args.fixture and source.stem == "JvmLaunchInputTests": required.extend(["scanner::ReviewJavaArgumentPolicy(", "scanner::CollectJvmLaunchInputs("])
        if args.fixture and source.stem == 'ModTests': required.extend(['scanner::DiscoverOpenJars(', 'scanner::StartupAgents(', 'scanner::ReadLocalArchive(', 'scanner::DiscoverModPaths(', 'scanner::ScanMods(', 'scanner::IdentifyExecutorComponent(', 'scanner::JvmInvocationRoles(', 'scanner::RouteExecutorClassBytes(', 'scanner::HasExecutorAgentEntries('])
        if args.fixture and source.stem == 'JvmCodeReviewTests': required.extend(['scanner::IdentifyExecutorComponent(', 'scanner::JvmInvocationRoles(', 'scanner::RouteExecutorClassBytes(', 'scanner::HasExecutorAgentEntries('])
        if args.fixture and source.stem == 'JvmLaunchInputTests': required.extend(['scanner::JvmLaunchArchiveReview::archivePath(', 'scanner::JvmLaunchArchiveReview::add(', 'scanner::StartupAgents(', 'scanner::ReadLocalArchive('])
        if args.fixture and source.stem == 'ContextTests': required.extend(['scanner::RecordValidatedJavaWriter(', 'scanner::ReviewLocalhostStagerText(', 'scanner::SpecificModuleIndicator('])
        if args.fixture and source.stem == 'InjectionTests': required.extend(['scanner::ReviewInlineJavaStagerText(', 'scanner::ReviewLocalhostStagerText(', 'scanner::CorrelateInjectionEvents(', 'scanner::CorrelatedRemoteThread('])
        if args.fixture and source.stem == 'JvmLaunchInputTests': required.extend(['scanner::ReadJavaWildcardArchives(', 'scanner::SelectOrderedJavaClassPath('])
        if args.fixture and source.stem == 'JavaWildcardTests': required.extend(['scanner::ReadJavaWildcardArchives(', 'scanner::SelectOrderedJavaClassPath('])
        if args.fixture and source.stem == 'OwnedJvmCacheBoundsTests': required.extend(['scanner::ReadJvmCodeCacheBounds('])
        if args.fixture and source.stem == 'DllTrustPolicyTests': required.extend(['scanner::dll_review::HasCheatNamingPattern(', 'scanner::dll_review::IsKnownSystemOrDriverDll('])
        if args.fixture and source.stem == 'MsbuildProjectTests': required.extend(['scanner::InspectMsbuildProject('])
        if args.fixture and source.stem == "JvmArgumentPolicyTests": required.append("scanner::ReviewJavaArgumentPolicy(")
        if args.fixture and source.stem == "MappingTests": required.append("scanner::ReviewMappedImages(")
        if args.fixture and source.stem == "CallbackRouteTests": required.append("scanner::ReviewImageCallbackRoutes(")
        if args.fixture and source.stem == "FilelessTests": required.append("scanner::FilelessIndicator(")
        if args.fixture and source.stem == "PayloadHostTests": required.append("scanner::ReviewPayloadHostFile(")
        if args.fixture and source.stem == "MsbuildProjectTests": required.append("scanner::ReviewActiveMsbuildProject(")
        if not count or int(count[1]) == 0 or "ROOT_PROTECTION_PROFILE 37" not in output or any(
                sum(name.startswith(prefix) for name in (virtualized if prefix.startswith("protection::") else mutations)) != 1 for prefix in required):
            raise RuntimeError("Protection coverage was not confirmed")
        report.update(encrypted_string_objects=int(count[1]), virtualized_functions=virtualized, mutation_functions=mutations)
        before, after = source.read_bytes(), target.read_bytes()
        def code_bytes(raw, rva):
            pe=struct.unpack_from("<I",raw,60)[0]
            for index in range(struct.unpack_from("<H",raw,pe+6)[0]):
                section=pe+264+40*index
                virtual_size,va,raw_size,file_offset=struct.unpack_from("<IIII",raw,section+8)
                if va<=rva and rva+16<=va+raw_size:
                    start=file_offset+rva-va
                    return raw[start:start+16]
            raise RuntimeError("Selected function is not backed by file data")
        source_pe=struct.unpack_from("<I",before,60)[0]
        image_base=struct.unpack_from("<Q",before,source_pe+24+24)[0]
        symbols=source.with_suffix(".map").read_text()
        verified_functions = []
        for qualified in required:
            *parents, name = qualified[:-1].split("::")
            namespace = "@".join(reversed(parents))
            rva=map_function_address(symbols, namespace, name)-image_base
            if code_bytes(before,rva)==code_bytes(after,rva):
                raise RuntimeError("Compiler left selected protected function unchanged: "+name)
            verified_functions.append(qualified[:-1])
        if not args.fixture or source.stem == "ScanProcess":
            raw_rules = verify_raw_rule_strings(before, after, symbols)
            report.update(raw_rule_strings_verified=True, raw_rule_string_count=raw_rules["entries"], raw_rule_digest=raw_rules["sha256"])
        report["verified_function_transforms"] = verified_functions
        report["compilation_modes"] = {name:("Virtualization" if name.startswith("protection::") else "Mutation") for name in verified_functions}
        report["mutation_binary_transform_verified"] = bool(mutations)
        string_probes = [b"javainjector/FnvHash", b"Root string ownership fixture"]
        if not args.fixture: string_probes.append(b"Unlisted executable image (review)")
        if args.fixture and source.stem in {"ModTests", "CatalogProtectionTests", "JvmRuntimeBoundaryTests", "PrefetchRuntimeTests", "HistoryCollectorsTests", "InventoryProtectionTests", "EncodedArchiveTests", "JvmCodeReviewTests", "JvmLaunchInputTests", "JvmArgumentPolicyTests", "ContextTests", "InjectionTests", "JavaWildcardTests", "OwnedJvmCacheBoundsTests", "DllTrustPolicyTests"}:
            expected_fixture_probes = [b"WalskyOptimizer", b"WalksyOptimizer", b"walsky.optimizer"]
            if any(probe not in before for probe in expected_fixture_probes):
                raise RuntimeError("Owned archive fixture SDK catalog inputs missing")
            string_probes.extend(expected_fixture_probes)

        from embed_ui_assets import ASSETS, ASSET_CHUNK_BYTES
        resource_inputs = [(name, (ROOT / name).read_bytes()) for name in ASSETS.values()]
        resource_chunks = [(name,[data[i:i+ASSET_CHUNK_BYTES] for i in range(0,len(data),ASSET_CHUNK_BYTES)]) for name,data in resource_inputs]
        if args.fixture and source.stem in {"UiAssetTests", "PayloadHostTests"}:
            string_probes.extend(chunk for _,chunks in resource_chunks for chunk in chunks if len(chunk)>=64)
        if source.stem in {"Root", "ScanProcess", "MsbuildProjectTests"}:
            string_probes.extend([b"Active MSBuild native injection capabilities (review)", b"Active MSBuild managed payload capabilities (review)"])
        probes=[v for v in string_probes if v in before]
        if not probes or any(value in after for value in probes):
            raise RuntimeError("Protected catalog string spot check failed")
        present_resources = [(name,data) for name,data in resource_inputs if all(chunk in before for chunk in dict(resource_chunks)[name])]
        if "ROOT_UI_ASSET_PROTECTION 1" not in output:
            raise RuntimeError("SDK UI asset encryption profile was not confirmed")
        if not args.fixture and len(present_resources) != len(resource_inputs):
            raise RuntimeError("Production UI asset inputs are missing from the source executable")
        if any(data in after for _, data in present_resources):
            raise RuntimeError("Protected output still contains complete plaintext UI resources")
        protected_resource_names={name for name,_ in present_resources}
        checked_chunks=[chunk for name,chunks in resource_chunks if name in protected_resource_names for chunk in chunks if len(chunk)>=64]
        if any(chunk in after for chunk in checked_chunks):
            raise RuntimeError("Protected output still contains plaintext UI SDK chunks")
        report["ui_sdk_chunks_verified"]=len(checked_chunks)
        report["ui_asset_protection_enabled"] = True
        report["ui_asset_binary_check_verified"] = True
        report["protected_ui_asset_inputs"] = {name: hashlib.sha256(data).hexdigest() for name, data in present_resources}
        report["virtualization_binary_transform_verified"]=True
        report["string_spot_check_verified"]=True
        raw = source.read_bytes()
        pe = struct.unpack_from("<I", raw, 60)[0]
        optional = pe + 24
        if raw[pe:pe+4] != b"PE\0\0" or struct.unpack_from("<H", raw, optional)[0] != 0x20b:
            raise RuntimeError("Expected a PE32+ source")
        original_imports = struct.unpack_from("<II", raw, optional+112+8)
        original_iat = struct.unpack_from("<II", raw, optional+112+12*8)
        section_count = struct.unpack_from("<H", raw, pe+6)[0]
        def offset(rva):
            for index in range(section_count):
                section=optional+240+40*index
                virtual_size,va,raw_size,file_offset=struct.unpack_from("<IIII",raw,section+8)
                if va<=rva<va+max(virtual_size,raw_size):
                    if rva-va>=raw_size: raise RuntimeError("Import in unbacked data")
                    return file_offset+rva-va
            raise RuntimeError("Unmapped source import")
        def string_at(rva):
            start=offset(rva);end=raw.find(b"\0",start,start+513)
            if end<0:raise RuntimeError("Unterminated source import name")
            return raw[start:end]
        records=bytearray();count=0
        for index in range(original_imports[1]//20):
            descriptor=struct.unpack_from("<IIIII",raw,offset(original_imports[0])+20*index)
            if not any(descriptor): break
            oft,_,_,dll_rva,iat=descriptor;dll=string_at(dll_rva)
            if dll==b"VMProtectSDK64.dll":continue
            for slot_index in range(8192):
                thunk=struct.unpack_from("<Q",raw,offset(oft)+8*slot_index)[0]
                if not thunk:break
                ordinal=(thunk&0xffff) if thunk>>63 else 0
                api=b"" if ordinal else string_at(thunk+2)
                records.extend(struct.pack("<IHHH",iat+8*slot_index,len(dll),len(api),ordinal)+dll+api)
                count+=1
        original_sections={(raw[optional+240+40*i:optional+240+40*i+8],struct.unpack_from("<I",raw,optional+240+40*i+12)[0]) for i in range(section_count)}
        protected=target.read_bytes();protected_pe=struct.unpack_from("<I",protected,60)[0]
        protected_sections=struct.unpack_from("<H",protected,protected_pe+6)[0]
        vendor=[]
        for index in range(protected_sections):
            section=protected_pe+264+40*index
            virtual_size,va,raw_size,_=struct.unpack_from("<IIII",protected,section+8)
            flags=struct.unpack_from("<I",protected,section+36)[0]
            if (protected[section:section+8],va) not in original_sections and not flags & (0x80000000|0x02000000):
                vendor.append((va,virtual_size or raw_size))
        if not vendor:raise RuntimeError("Protected VM sections missing")
        records.extend(struct.pack("<I",len(vendor)))
        for region in vendor:records.extend(struct.pack("<II",*region))
        compat=struct.pack("<16sIIII",b"ROOT_VMP_IAT1\0\0\0",len(records),count,*original_iat)
        with target.open("ab") as stream:
            stream.write(records+compat)
        for operation in ("--stamp", "--verify"):
            code, output = run([sys.executable, ROOT / "tools/sign_integrity.py",
                                operation, target, "--header", args.header.resolve()])
            if code:
                raise RuntimeError("Protected build seal failed: " + output)
        report["candidate_size_bytes"] = target.stat().st_size
        report["size_budget_bytes"] = MAX_PROTECTED_BYTES
        if target.stat().st_size > MAX_PROTECTED_BYTES:
            raise RuntimeError("Protected candidate exceeds the 40 MiB size budget; do not distribute")
        report["candidate_sha256"] = digest(target)
        code, output = run([target] if args.fixture else [target, args.validation_arg], timeout=45, cwd=args.validation_cwd.resolve() if args.validation_cwd else None)
        report["runtime_validation_exit_code"] = code
        report["integrity_exit_code"] = code
        if output: report["native_diagnostic"] = output
        if code:
            raise RuntimeError("Protected fixture/runtime validation failed; inspect native_diagnostic; do not distribute" if args.fixture else "Protected candidate failed native integrity validation; do not distribute")
        if initial_sources != source_hashes():
            raise RuntimeError("Source changed during protection; candidate is stale")
        report["status"] = "integrity_passed_ui_validation_required"
        print("Protected candidate passed native integrity validation:", target)
    except Exception as exc:
        report.update(status="blocked_do_not_distribute", error=str(exc))
        raise
    finally:
        receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

if __name__ == "__main__":
    main()
