"""Owned release-gate tests; no protector or sample execution required."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from protection_policy import validate_protected_candidate, REQUIRED_FUNCTIONS
from protect_scanner import map_function_address

def main():
    checks = 0
    nested = " 0001:000aafb0 ?<lambda_invoker_cdecl>@<lambda_2>@?EM@??RunSystemForensicsCore@scanner@@YAXPEAXIAEAUScanSummary@3@AEBU?$atomic@_N@std@@@Z@SAHPEAUHWND__@@_J@Z 00000001400abfb0 f SystemForensics.cpp.obj\n"
    exact = " 0001:000b4550 ?RunSystemForensicsCore@scanner@@YAXPEAXIAEAUScanSummary@1@AEBU?$atomic@_N@std@@@Z 00000001400b5550 f SystemForensics.cpp.obj\n"
    assert map_function_address(nested+exact,"scanner","RunSystemForensicsCore")==0x1400b5550
    checks+=1
    for symbols in (nested, exact+exact.replace("00000001400b5550","00000001400b5650")):
        try:map_function_address(symbols,"scanner","RunSystemForensicsCore")
        except RuntimeError:checks+=1
        else:raise AssertionError("Accepted nested-only or ambiguous private function identity")
    member = " 0001:00065990 ?Archive@Analyzer@mod_review@scanner@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z 0000000140066990 f ModScanner.cpp.obj\n"
    local_lambda = " 0001:00070000 ??R<lambda_2>@?1??Archive@Analyzer@mod_review@scanner@@QEAAXXZ 0000000140071000 f ModScanner.cpp.obj\n"
    assert map_function_address(local_lambda+member,"Analyzer@mod_review@scanner","Archive")==0x140066990
    checks+=1
    try:map_function_address(local_lambda,"Analyzer@mod_review@scanner","Archive")
    except RuntimeError:checks+=1
    else:raise AssertionError("Accepted nested member lambda instead of exact function")
    with tempfile.TemporaryDirectory(prefix="root-protection-policy-") as folder:
        exe, path = Path(folder)/"owned.bin", Path(folder)/"owned.json"
        exe.write_bytes(b"Owned policy fixture, not executable")
        sources={"owned.cpp":"source-hash", **{name:"resource-hash" for name in ("src/report/report.html", "assets/webui/index.html", "assets/webui/styles.css", "assets/webui/native.css", "assets/webui/app.js")}}
        good={"source_executable":"Root.exe","runtime_validation_argument":"--verify-integrity","profile_version":37,"fixture":False,"status":"integrity_passed_ui_validation_required",
              "debugger_blocking_enabled":True,"debugger_blocking_scope":"user_mode_startup_and_integrity_checks","windows_debugger_guard":True,"kernel_debugger_blocking":False,"virtual_machine_blocking":False,
              "integrity_exit_code":0,"raw_rule_strings_verified":True,"raw_rule_string_count":127,"candidate_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),
              "scanner_source_hashes":sources,"virtualization_binary_transform_verified":True,"string_spot_check_verified":True,
              "verified_function_transforms":sorted(REQUIRED_FUNCTIONS),
              "mutation_binary_transform_verified":True,"compilation_modes":{name:("Virtualization" if name.startswith("protection::") else "Mutation") for name in REQUIRED_FUNCTIONS},"encrypted_string_objects":1005,"ui_asset_protection_enabled":True,"ui_asset_binary_check_verified":True,"protected_ui_asset_inputs":{k:v for k,v in sources.items() if k!="owned.cpp"}}
        def write(value):path.write_text(json.dumps(value),encoding="utf-8")
        write(good);validate_protected_candidate(exe,path,sources);checks+=1
        cases=[("verified_function_transforms",[name for name in sorted(REQUIRED_FUNCTIONS) if name!="protection::integrity_state::InitializeLocked"]),("verified_function_transforms",[name for name in sorted(REQUIRED_FUNCTIONS) if name!="scanner::EnumerateMinecraftProcesses"]),("raw_rule_strings_verified",False),("raw_rule_string_count",0),("raw_rule_string_count",True),("source_executable","WebViewSmoke.exe"),("runtime_validation_argument","--socials"),("profile_version",32),("fixture",True),("status","blocked_do_not_distribute"),
               ("integrity_exit_code",2),("candidate_sha256","0"*64),
               ("scanner_source_hashes",{}),("virtualization_binary_transform_verified",False),
               ("string_spot_check_verified",False),("verified_function_transforms",["protection::Healthy"]),
               ("compilation_modes",{name:("Ultra" if name=="scanner::RunDllForensics" else ("Virtualization" if name.startswith("protection::") else "Mutation")) for name in REQUIRED_FUNCTIONS}),("compilation_modes",{}),("encrypted_string_objects",0),("encrypted_string_objects",True),("ui_asset_protection_enabled",False),("ui_asset_binary_check_verified",False),("protected_ui_asset_inputs",{})]
        for required in ['scanner::CorrelateInjectionEvents', 'scanner::CorrelatedRemoteThread', 'scanner::SpecificModuleIndicator']:
            cases.append(("verified_function_transforms", [n for n in sorted(REQUIRED_FUNCTIONS) if n != required]))
        for required in ['scanner::dll_review::HasCheatNamingPattern', 'scanner::dll_review::IsKnownSystemOrDriverDll']:
            cases.append(("verified_function_transforms", [n for n in sorted(REQUIRED_FUNCTIONS) if n != required]))
        cases.extend([("profile_version",33),("debugger_blocking_enabled",False),("debugger_blocking_enabled",1),
                      ("debugger_blocking_scope","none"),("kernel_debugger_blocking",True),("virtual_machine_blocking",True)])
        cases.extend([("profile_version",34),("windows_debugger_guard",False),("windows_debugger_guard",1)])
        cases.extend([("profile_version",36),("profile_version",35),("compilation_modes",{name:"Ultra" for name in REQUIRED_FUNCTIONS})])
        for field,value in cases:
            receipt=copy.deepcopy(good);receipt[field]=value;write(receipt)
            try:validate_protected_candidate(exe,path,sources)
            except ValueError:checks+=1
            else:raise AssertionError("Accepted invalid "+field)
        write(good);exe.write_bytes(exe.read_bytes()+b"changed")
        try:validate_protected_candidate(exe,path,sources)
        except ValueError:checks+=1
        else:raise AssertionError("Accepted modified bytes")
        path.unlink()
        try:validate_protected_candidate(exe,path,sources)
        except ValueError:checks+=1
        else:raise AssertionError("Accepted absent receipt")
    print("PASS",checks,"release protection policy checks")
if __name__=="__main__":main()
