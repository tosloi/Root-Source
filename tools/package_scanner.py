"""Build, validate and package only the scanner; never include bot data or scan reports."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
TESTS = [
    'CapturedHookEvidenceTests', 'CapturedHookReviewTests', 'CapturedHookHistoryTests',
    'CombatCodeTests', 'KnownModComponentTests', 'ArchiveReplacementTests', 'NativeLibraryReviewTests',
    'CatalogProtectionTests', 'NativeFileWalkTests', 'NativeBufferOpsTests', 'NativeImportMetadataTests', 'UiAssetTests', 'PeSieveReviewTests', 'IntegrityTests', 'ProtectedStringTests', 'WindowsHistoryTests', 'RuntimeSetupTests', 'ScannerTests', 'LocationTests', 'ThreadSnapshotTests', 'RemoteExportTests',
    'ImageCodeTests', 'DllIdentityTests', 'DllExportTests', 'ModuleSnapshotTests', 'ContextTests', 'FilelessTests', 'ScriptBlockFragmentTests', 'JournalTests',
    'JournalProgressTests', 'ModTests', 'RuntimeJarTests', 'InjectionTests',
    'MappingTests', 'FilelessLayoutTests', 'NativeLoaderTests', 'JvmReviewTests', 'JvmReviewIntegrationTests',
    'CallbackRouteTests', 'JvmLaunchInputTests', 'JavaWildcardTests', 'MainImageTests', 'ProcessTrustTests', 'MsbuildProjectTests', 'LocalArchiveReadTests',
    'JvmArgumentPolicyTests', 'TelemetryEntryTests', 'ArchiveResourceTests', 'CompressedArchiveTests', 'EncodedArchiveTests', 'ArchiveContentRoutingTests',
    'JvmBytecodeTests', 'JvmCodeReviewTests', 'JvmInjectionCoverageTests', 'RelocatedExecutorTests', 'JvmInjectionMemoryTests', 'JvmInjectionParserFuzz', 'JvmLiteralTests', 'DetourEntryTests', 'UsnRecordTests',
    'JvmCacheSegmentTests', 'DecoderFuzzTests', 'EmbeddedPayloadTests', 'EmbeddedPayloadFuzzTests', 'PePngResourceTests', 'ClrChunkTests', 'PayloadHostTests',
]

def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def source_hashes():
    suffixes = {'.cpp', '.c', '.h', '.hpp', '.inc', '.rc', '.html', '.css', '.js'}
    paths = [ROOT / 'CMakeLists.txt', ROOT / 'tools/sign_integrity.py', ROOT / 'tools/package_scanner.py', ROOT / 'tools/protect_scanner.py', ROOT / 'tools/vmprotect-root.lua', ROOT / 'docs/KNOWN-MOD-ARCHIVES.json', ROOT / 'docs/KNOWN-MOD-COMPONENTS.json', ROOT / 'tools/generate_known_mod_components.py', ROOT / 'tools/test_java_launch_inputs.py', ROOT / 'tools/protection_policy.py', ROOT / 'tools/protection_policy_tests.py', ROOT / 'tools/embed_ui_assets.py']
    paths += [p for p in (ROOT/'tools').glob('*') if p.is_file() and p.suffix in {'.cpp','.hpp','.cjs'}]
    paths += [p for p in (ROOT / 'src').rglob('*') if p.is_file() and p.suffix in suffixes]
    paths += [ROOT / p for p in ('assets/root.ico', 'assets/root-icon.png', 'assets/root-tree-fill.webp')]
    paths += [p for p in (ROOT / 'assets/webui').rglob('*') if p.is_file()]
    paths += [p for p in (ROOT / 'third_party/webview2').rglob('*') if p.is_file()]
    paths += [p for p in (ROOT / 'third_party/pe-sieve').rglob('*') if p.is_file()]
    paths += [ROOT / 'THIRD-PARTY-NOTICES.txt']
    return {p.relative_to(ROOT).as_posix(): sha(p) for p in sorted(paths)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cmake', required=True)
    parser.add_argument('--java', required=True)
    parser.add_argument('--protected-exe', type=Path, required=True)
    parser.add_argument('--protection-receipt', type=Path, required=True)
    parser.add_argument('--live-pid', type=int)
    parser.add_argument('--asan-executable', type=Path)
    parser.add_argument('--embedded-asan-executable', type=Path)
    parser.add_argument('--jvm-injection-asan-executable', type=Path)
    args = parser.parse_args()
    build, output = ROOT / 'build-ninja', ROOT / 'release'
    cache_text = (build / 'CMakeCache.txt').read_text(encoding='utf-8')
    if not re.search(r'^CMAKE_BUILD_TYPE:STRING=Release$', cache_text, re.MULTILINE):
        raise RuntimeError('Packaging requires a configured Release build')
    logs = build / 'release-validation'
    logs.mkdir(parents=True, exist_ok=True)
    initial_sources = source_hashes()
    from protection_policy import validate_protected_candidate
    candidate = args.protected_exe.resolve()
    protection_receipt = validate_protected_candidate(candidate, args.protection_receipt, initial_sources)
    validation = []

    def run(name, command, timeout=60, record=True):
        path = logs / (name + '.log')
        with path.open('w', encoding='utf-8') as log:
            result = subprocess.run([str(value) for value in command], cwd=ROOT, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=timeout,
                                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        if result.returncode:
            raise RuntimeError(name + ' failed (exit ' + str(result.returncode) + '); see ' + str(path))
        if record:
            text = path.read_text(encoding='utf-8', errors='replace')
            if 'ERROR: AddressSanitizer' in text:
                raise RuntimeError('AddressSanitizer reported a failure; see ' + str(path))
            item = {'name': name, 'status': 'passed', 'exit_code': result.returncode}
            if re.search(r'\bSKIP(?:PED)?\b', text, re.IGNORECASE):
                item['status'] = 'passed_with_reported_skips'
            match = re.search(r'^PASS (\d+)\b', text, re.MULTILINE)
            if match:
                item['reported_checks_or_cases'] = int(match.group(1))
            validation.append(item)
        print(name + ': passed', flush=True)

    native = ['NativeThreadEntryTests', 'NativeInstructionTests']
    run('Build', [args.cmake, '--build', build, '--target', 'MinecraftScanner', 'ScanProcess',
                  *TESTS, *native, '--parallel', '4'], timeout=600, record=False)
    run('ProtectedReleasePolicy', [sys.executable, ROOT/'tools/protection_policy_tests.py'])
    run('IndependentBuildSeal', [sys.executable, ROOT/'tools/sign_integrity.py', '--verify', build/'Root.exe', '--header', build/'generated/RootBuildKey.hpp'])
    mt_match=re.search(r'^CMAKE_MT:FILEPATH=(.+)$',cache_text,re.MULTILINE)
    if not mt_match:raise RuntimeError('Windows manifest tool unavailable')
    admin_manifest=logs/'root-execution.manifest'
    run('EmbeddedExecutionManifest', [mt_match.group(1), '-inputresource:'+str(build/'Root.exe')+';#1', '-out:'+str(admin_manifest)])
    manifest=ET.fromstring(admin_manifest.read_bytes())
    elevation=manifest.find('.//{urn:schemas-microsoft-com:asm.v3}requestedExecutionLevel')
    if elevation is None or elevation.get('level')!='asInvoker' or elevation.get('uiAccess')!='false':
        raise RuntimeError('Root must use the caller token with uiAccess disabled')

    run('OwnedJavaLauncherAndVerification', [sys.executable, ROOT / 'tools/test_java_launch_inputs.py', args.java])
    for name in TESTS:
        run(name, [build / (name + '.exe')])
    for name in native:
        run(name, [build / (name + '.exe'), args.java, build / 'launcher-java-fixture'])
    if args.asan_executable:
        asan = args.asan_executable.resolve()
        dependencies = [ROOT / 'tools/decoder_fuzz_tests.cpp', ROOT / 'src/scanner/JvmBytecode.hpp',
                        ROOT / 'src/scanner/DetourEntry.hpp', ROOT / 'src/scanner/ArchivePayloadEvidence.hpp',
                        ROOT / 'src/scanner/JvmLiteralStrings.hpp', ROOT / 'src/scanner/JvmCodeCapabilities.hpp']
        if not asan.is_file() or asan.stat().st_mtime_ns < max(p.stat().st_mtime_ns for p in dependencies):
            raise RuntimeError('AddressSanitizer decoder executable is missing or stale')
        run('DecoderFuzzAddressSanitizer', [asan])
    if args.embedded_asan_executable:
        asan = args.embedded_asan_executable.resolve()
        dependencies = [ROOT / 'tools/embedded_payload_fuzz_tests.cpp', ROOT / 'tools/embedded_payload_fixtures.hpp']
        dependencies += [ROOT / 'src/scanner' / name for name in (
            'EmbeddedPayload.hpp', 'PayloadBase64.hpp', 'PePngResources.hpp', 'ClrPayloadChunks.hpp')]
        if not asan.is_file() or asan.stat().st_mtime_ns < max(p.stat().st_mtime_ns for p in dependencies):
            raise RuntimeError('AddressSanitizer embedded parser executable is missing or stale')
        run('EmbeddedPayloadAddressSanitizer', [asan])

    if args.jvm_injection_asan_executable:
        asan=args.jvm_injection_asan_executable.resolve()
        dependencies=[ROOT/'tools'/name for name in ('jvm_injection_parser_fuzz.cpp','jvm_injection_fixtures.hpp','embedded_payload_fixtures.hpp','mod_fixtures.hpp')]
        dependencies += [ROOT/'src/scanner'/name for name in ('ClassAnalysis.hpp','JvmBytecode.hpp','JvmCodeCapabilities.hpp','ExecutorCohorts.hpp','EmbeddedExecutor.hpp')]
        if not asan.is_file() or asan.stat().st_mtime_ns < max(p.stat().st_mtime_ns for p in dependencies):
            raise RuntimeError('JVM injection parser sanitizer executable is missing or stale')
        run('JvmInjectionParserAddressSanitizer',[asan])

    reference = None
    if args.live_pid:
        report = logs / 'live-reference.html'
        run('LiveReferenceScan', [build / 'ScanProcess.exe', args.live_pid, report], record=False)
        text = report.read_text(encoding='utf-8')
        match = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', text, re.S)
        if not match:
            raise RuntimeError('Live reference report data missing')
        data = json.loads(match.group(1))
        identity = re.search(r'^Scanned process PID: (\d+)$', (logs / 'LiveReferenceScan.log').read_text(encoding='utf-8'), re.M)
        if not identity or int(identity.group(1)) != args.live_pid:
            raise RuntimeError('Live reference target identity mismatch')
        if data['findings']:
            raise RuntimeError('Live reference findings require review before packaging; report retained locally')
        reference = {'findings': 0, 'scope': 'Selected-process reference scan; not independently verified clean or a real cheat sample'}

    sources = source_hashes()
    if sources != initial_sources:
        raise RuntimeError('Scanner source changed during build/validation; refusing a stale package')
    compiler = {}
    for path in (build / 'CMakeFiles').glob('*/CMakeCXXCompiler.cmake'):
        text = path.read_text(encoding='utf-8')
        for key in ('CMAKE_CXX_COMPILER_ID', 'CMAKE_CXX_COMPILER_VERSION'):
            match = re.search(r'set\(' + key + r' "([^"]+)"\)', text)
            if match:
                compiler[key] = match.group(1)
    revision = subprocess.check_output(['git', '-c', 'safe.directory=' + ROOT.as_posix(),
                                        'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', '-c', 'safe.directory=' + ROOT.as_posix(),
                                    'status', '--porcelain', '--untracked-files=all', '--',
                                    'CMakeLists.txt', 'src', 'assets'], cwd=ROOT, text=True)
    key_header=(build/'generated/RootBuildKey.hpp').read_text()
    key_match=re.search(r'BuildPublicKey=\{([^}]+)\}',key_header)
    if not key_match:raise RuntimeError('Build integrity public key missing')
    public_key=bytes(int(part) for part in key_match.group(1).split(','))
    if len(public_key)!=72:raise RuntimeError('Build integrity public key malformed')
    # Verify the exact protected file independently; never substitute build-ninja/Root.exe.
    run('ProtectedBuildSeal', [sys.executable, ROOT/'tools/sign_integrity.py', '--verify', candidate, '--header', build/'generated/RootBuildKey.hpp'])
    run('ProtectedRuntimeGate', [candidate, '--verify-integrity'])
    validate_protected_candidate(candidate, args.protection_receipt, sources)
    metadata = {
        'schema_version': 1, 'build_integrity': {'scheme':'ECDSA-P256/SHA256 build seal', 'public_key_sha256':hashlib.sha256(public_key).hexdigest()}, 'built_at_utc': datetime.now(timezone.utc).isoformat(),
        'base_revision': revision, 'working_tree_changes_included': bool(dirty.strip()),
        'execution_level': 'asInvoker', 'configuration': 'Release', 'architecture': 'x64', 'compiler': compiler,
        'executable': 'Root.exe', 'sha256': sha(candidate), 'protection': {'profile_version': 7, 'verified_functions': protection_receipt['verified_function_transforms'], 'encrypted_string_objects': protection_receipt['encrypted_string_objects']},
        'scanner_source_identity_sha256': hashlib.sha256(json.dumps(sources, sort_keys=True).encode()).hexdigest(),
        'scanner_source_hashes': sources, 'validation': validation, 'live_reference': reference,
        'limits': 'Source and binary identities are recorded; this is not signing or independent reproducibility attestation. Reports, credentials and bot source are excluded.',
    }
    output.mkdir(exist_ok=True)
    shutil.copyfile(candidate, output / 'Root.exe')
    if sha(output / 'Root.exe') != metadata['sha256']:
        raise RuntimeError('Release copy hash mismatch')
    (output / 'Root.build.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
    shutil.copyfile(ROOT / 'THIRD-PARTY-NOTICES.txt', output / 'THIRD-PARTY-NOTICES.txt')
    archive = output / 'Root-update.zip'
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        package.write(output / 'Root.exe', 'Root.exe')
        package.write(output / 'Root.build.json', 'Root.build.json')
        package.write(output / 'THIRD-PARTY-NOTICES.txt', 'THIRD-PARTY-NOTICES.txt')
    with zipfile.ZipFile(archive) as package:
        if package.namelist() != ['Root.exe', 'Root.build.json', 'THIRD-PARTY-NOTICES.txt'] or package.testzip() is not None:
            raise RuntimeError('Release package structure/CRC verification failed')
        if hashlib.sha256(package.read('Root.exe')).hexdigest() != metadata['sha256']:
            raise RuntimeError('Packaged executable hash mismatch')
    print('Verified scanner package: ' + str(archive), flush=True)
    print('Root.exe SHA-256: ' + metadata['sha256'], flush=True)
    print('Package SHA-256: ' + sha(archive), flush=True)

if __name__ == '__main__':
    main()
