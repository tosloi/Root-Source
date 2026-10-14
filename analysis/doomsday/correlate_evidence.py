"""Reproduce offline correlation of supplied reports and recorded native bytes."""
import hashlib
import json
import pathlib
import re

root = pathlib.Path(__file__).resolve().parent
project = root.parent.parent
build = project / 'build-ninja'
sample = pathlib.Path.home() / 'Downloads/doomsday client/vek2ne81loh.jar'
digest = lambda data: hashlib.sha256(data).hexdigest()
native = (root / 'decoded/native-2.bin').read_bytes()
code = (build / 'native-loader-start.bin').read_bytes()
prefix = (build / 'native-loader-header.bin').read_bytes()[:64]
assert len(code) == 256 and len(prefix) == 64
assert digest(sample.read_bytes()) == 'bdcb9bd162125d9831878e8494046dfc9411a7625e4ca1772ba91b0f87aaae09'
assert native[0x1ac58:0x1ac58 + 256] == code
assert native[:64] == prefix
events = [json.loads(line) for line in (build / 'doomsday-transition-1920.jsonl').read_text(encoding='utf-8-sig').splitlines()]
observed = [e for e in events if e.get('kind') == 'thread' and e.get('tid') == 19288 and not e.get('baseline')]
assert len(observed) == 1
address = observed[0]['start']
assert address == 0x21f8b530000 + 0x1ac58
modules = [e for e in events if e.get('kind') == 'module']
assert modules and not any(e['base'] <= address < e['base'] + e['size'] for e in modules)

report_root = pathlib.Path.home() / 'AppData/Local/Temp/RootScanner'
results = []
for state, filename in [('injected','scan-13878156.html'), ('self_destructed','scan-13922984.html'), ('clean_restart','scan-14013562.html')]:
    raw = (report_root / filename).read_bytes()
    match = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', raw.decode('utf-8-sig'), re.S)
    assert match, filename
    report = json.loads(match.group(1))
    findings = report['findings']
    native_findings = [f for f in findings if f.get('message') == 'Native loader matching observed Doomsday injection (review)']
    results.append(dict(state=state, file=filename, sha256=digest(raw), pid=report['pid'],
                        process_started_as_reported=report['process_started'],
                        finding_count=len(findings), native_findings=native_findings))
assert results[0]['pid'] == results[1]['pid'] == 1920
assert results[0]['process_started_as_reported'] == results[1]['process_started_as_reported']
assert all(len(r['native_findings']) == 1 for r in results[:2])
assert all(int(r['native_findings'][0]['address'],16) == address for r in results[:2])
assert results[2]['pid'] != 1920 and results[2]['finding_count'] == 0
output = dict(sample_sha256=digest(sample.read_bytes()), native_sha256=digest(native),
              thread_code_sha256=digest(code), prefix64_sha256=digest(prefix),
              recorded_thread=observed[0], outside_recorded_modules=True,
              exact_native_code_and_prefix_match=True, reports=results,
              limitations=['Observer does not identify the external writer.',
                           'The thread event timestamp precedes its recorded creation time by about 14 ms because polling timestamps were taken before enumeration; creation time is retained separately.',
                           'Report process_started strings are compared verbatim, not interpreted as UTC.',
                           'Retained code does not prove cheat features remain active.',
                           'No current live Minecraft process was scanned in this forensic pass.'])
(root / 'forensic-correlation.json').write_text(json.dumps(output,indent=2))
print('PASS: sample hash, 256-byte code match, 64-byte prefix match, thread address, module exclusion, and three report states.')
