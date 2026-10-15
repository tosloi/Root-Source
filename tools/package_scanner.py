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

ROOT = Path(__file__).resolve().parent.parent
TESTS = [
    'ScannerTests', 'LocationTests', 'ThreadSnapshotTests', 'RemoteExportTests',
    'ImageCodeTests', 'ContextTests', 'FilelessTests', 'ScriptBlockFragmentTests', 'JournalTests',
    'JournalProgressTests', 'ModTests', 'RuntimeJarTests', 'InjectionTests',
    'MappingTests', 'FilelessLayoutTests', 'NativeLoaderTests', 'JvmReviewTests', 'JvmReviewIntegrationTests',
    'CallbackRouteTests', 'JvmLaunchInputTests', 'MainImageTests', 'ProcessTrustTests', 'MsbuildProjectTests', 'LocalArchiveReadTests',
    'JvmArgumentPolicyTests', 'TelemetryEntryTests', 'ArchiveResourceTests',
    'JvmBytecodeTests', 'JvmCodeReviewTests', 'JvmLiteralTests', 'DetourEntryTests', 'UsnRecordTests',
    'JvmCacheSegmentTests', 'DecoderFuzzTests', 'EmbeddedPayloadTests', 'EmbeddedPayloadFuzzTests', 'PePngResourceTests', 'ClrChunkTests', 'PayloadHostTests',
]

def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def source_hashes():
    suffixes = {'.cpp', '.c', '.h', '.hpp', '.inc', '.rc', '.html', '.css', '.js'}
    paths = [ROOT / 'CMakeLists.txt']
    paths += [p for p in (ROOT / 'src').rglob('*') if p.is_file() and p.suffix in suffixes]
    paths += [ROOT / p for p in ('assets/root.ico', 'assets/root-icon.png', 'assets/fonts/Poppins-Regular.ttf',
               'assets/fonts/Poppins-Bold.ttf', 'assets/fonts/Poppins-SemiBold.ttf', 'assets/summer-oak.rgba')]
    paths += [p for p in (ROOT / 'assets/webui').rglob('*') if p.is_file()]
    paths += [p for p in (ROOT / 'third_party/webview2').rglob('*') if p.is_file()]
    return {p.relative_to(ROOT).as_posix(): sha(p) for p in sorted(paths)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cmake', required=True)
    parser.add_argument('--java', required=True)
    parser.add_argument('--live-pid', type=int)
    parser.add_argument('--asan-executable', type=Path)
    parser.add_argument('--embedded-asan-executable', type=Path)
    args = parser.parse_args()
    build, output = ROOT / 'build-ninja', ROOT / 'release'
    cache_text = (build / 'CMakeCache.txt').read_text(encoding='utf-8')
    if not re.search(r'^CMAKE_BUILD_TYPE:STRING=Release$', cache_text, re.MULTILINE):
        raise RuntimeError('Packaging requires a configured Release build')
    logs = build / 'release-validation'
    logs.mkdir(parents=True, exist_ok=True)
    initial_sources = source_hashes()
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
                  *TESTS, *native, '--parallel', '4'], timeout=300, record=False)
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

    reference = None
    if args.live_pid:
        report = logs / 'live-reference.html'
        run('LiveReferenceScan', [build / 'ScanProcess.exe', args.live_pid, report], record=False)
        text = report.read_text(encoding='utf-8')
        match = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', text, re.S)
        if not match:
            raise RuntimeError('Live reference report data missing')
        data = json.loads(match.group(1))
        if data['pid'] != args.live_pid:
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
    metadata = {
        'schema_version': 1, 'built_at_utc': datetime.now(timezone.utc).isoformat(),
        'base_revision': revision, 'working_tree_changes_included': bool(dirty.strip()),
        'configuration': 'Release', 'architecture': 'x64', 'compiler': compiler,
        'executable': 'Root.exe', 'sha256': sha(build / 'Root.exe'),
        'scanner_source_identity_sha256': hashlib.sha256(json.dumps(sources, sort_keys=True).encode()).hexdigest(),
        'scanner_source_hashes': sources, 'validation': validation, 'live_reference': reference,
        'limits': 'Source and binary identities are recorded; this is not signing or independent reproducibility attestation. Reports, credentials and bot source are excluded.',
    }
    output.mkdir(exist_ok=True)
    shutil.copyfile(build / 'Root.exe', output / 'Root.exe')
    if sha(output / 'Root.exe') != metadata['sha256']:
        raise RuntimeError('Release copy hash mismatch')
    (output / 'Root.build.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
    archive = output / 'Root-update.zip'
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        package.write(output / 'Root.exe', 'Root.exe')
        package.write(output / 'Root.build.json', 'Root.build.json')
    with zipfile.ZipFile(archive) as package:
        if package.namelist() != ['Root.exe', 'Root.build.json'] or package.testzip() is not None:
            raise RuntimeError('Release package structure/CRC verification failed')
        if hashlib.sha256(package.read('Root.exe')).hexdigest() != metadata['sha256']:
            raise RuntimeError('Packaged executable hash mismatch')
    print('Verified scanner package: ' + str(archive), flush=True)
    print('Root.exe SHA-256: ' + metadata['sha256'], flush=True)
    print('Package SHA-256: ' + sha(archive), flush=True)

if __name__ == '__main__':
    main()
