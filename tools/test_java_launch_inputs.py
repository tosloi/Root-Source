"""Validate launcher syntax against an installed Java using a harmless owned class."""
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import zipfile

root = Path(__file__).resolve().parent.parent
fixture = root / 'build-ninja' / 'launcher-java-fixture'
fixture.mkdir(parents=True, exist_ok=True)
java = Path(sys.argv[1])

def u2(value): return struct.pack('>H', value)
def u4(value): return struct.pack('>I', value)
def utf(text):
    data = text.encode('ascii')
    return b'\x01' + u2(len(data)) + data
def one(tag, index): return bytes([tag]) + u2(index)
def pair(tag, first, second): return bytes([tag]) + u2(first) + u2(second)

# main prints only the synthetic root.marker property. No files/network/agents.
constants = [utf('RootLaunchLexerFixture'), one(7, 1), utf('java/lang/Object'), one(7, 3),
    utf('main'), utf('([Ljava/lang/String;)V'), utf('Code'), utf('java/lang/System'), one(7, 8),
    utf('getProperty'), utf('(Ljava/lang/String;)Ljava/lang/String;'), pair(12, 10, 11), pair(10, 9, 12),
    utf('root.marker'), one(8, 14), utf('out'), utf('Ljava/io/PrintStream;'), pair(12, 16, 17),
    pair(9, 9, 18), utf('java/io/PrintStream'), one(7, 20), utf('println'), utf('(Ljava/lang/String;)V'),
    pair(12, 22, 23), pair(10, 21, 24)]
code = bytes.fromhex('b20013120fb8000db60019b1')
attribute = u2(2) + u2(1) + u4(len(code)) + code + u2(0) + u2(0)
method = u2(9) + u2(5) + u2(6) + u2(1) + u2(7) + u4(len(attribute)) + attribute
blob = bytes.fromhex('cafebabe00000034') + u2(len(constants)+1) + b''.join(constants)
blob += u2(0x21)+u2(2)+u2(4)+u2(0)+u2(0)+u2(1)+method+u2(0)
(fixture / 'RootLaunchLexerFixture.class').write_bytes(blob)
argument_file = fixture / 'launch.args'
argument_file.write_text('# inert fixture\n-cp "' + fixture.as_posix() +
    '"\n-Droot.marker="quoted fixture marker"\nRootLaunchLexerFixture\n-javaagent:application-only.jar\n', encoding='ascii')
environment = os.environ.copy()
for key in ('JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS', 'CLASSPATH'):
    environment.pop(key, None)
def run(arguments, expected, extra=None):
    env = environment | (extra or {})
    result = subprocess.run([str(java), *arguments], env=env, capture_output=True, text=True,
                            timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode or result.stdout.strip() != expected:
        raise RuntimeError('Owned Java launcher fixture failed; return code ' + str(result.returncode))

# An older, verifier-supported class version needs no StackMapTable. Its main
# returns immediately; unreachable NOP/ret suffixes must not hide real code
# from the scanner's control-flow decoder. No loader/API fixture is executed.
dead_constants = [utf('RootDeadTailFixture'), one(7, 1), utf('java/lang/Object'), one(7, 3),
                  utf('main'), utf('([Ljava/lang/String;)V'), utf('Code')]
for dead_code in (b'\xb1\x00', b'\xb1\xa9\x00'):
    dead_attribute = u2(0)+u2(1)+u4(len(dead_code))+dead_code+u2(0)+u2(0)
    dead_method = u2(9)+u2(5)+u2(6)+u2(1)+u2(7)+u4(len(dead_attribute))+dead_attribute
    dead_blob = bytes.fromhex('cafebabe00000031')+u2(8)+b''.join(dead_constants)
    dead_blob += u2(0x21)+u2(2)+u2(4)+u2(0)+u2(0)+u2(1)+dead_method+u2(0)
    (fixture / 'RootDeadTailFixture.class').write_bytes(dead_blob)
    run(['-Xverify:all', '-cp', str(fixture), 'RootDeadTailFixture'], '')
print('PASS actual Java full verification of owned return-only methods with unreachable NOP/legacy-ret tails')

# A valid handler protects unreachable instructions. Its body must not become
# reachable in the scanner merely because an exception-table entry exists.
dead_handler_code = bytes.fromhex('b10057b1')
dead_handler_attribute = (u2(1)+u2(1)+u4(len(dead_handler_code))+dead_handler_code+
                          u2(1)+u2(1)+u2(2)+u2(2)+u2(0)+u2(0))
dead_handler_method = u2(9)+u2(5)+u2(6)+u2(1)+u2(7)+u4(len(dead_handler_attribute))+dead_handler_attribute
dead_handler_blob = bytes.fromhex('cafebabe00000031')+u2(8)+b''.join(dead_constants)
dead_handler_blob += u2(0x21)+u2(2)+u2(4)+u2(0)+u2(0)+u2(1)+dead_handler_method+u2(0)
(fixture / 'RootDeadTailFixture.class').write_bytes(dead_handler_blob)
run(['-Xverify:all', '-cp', str(fixture), 'RootDeadTailFixture'], '')
print('PASS actual Java full verification of an owned return-only method with an unreachable protected range/handler')

verification_cases = [
    ([], False, True),
    (['-XX:-BytecodeVerificationRemote'], False, False),
    (['-XX:-BytecodeVerificationLocal'], False, True),
    (['-noverify', '-XX:+BytecodeVerificationRemote'], False, True),
    (['-Xverify:all', '-XX:-BytecodeVerificationRemote'], True, True),
    (['-Xverify:all', '-XX:-BytecodeVerificationRemote', '-XX:-BytecodeVerificationLocal'], False, False),
    (['-noverify', '-verify'], True, True),
    (['-noverify', '-verifyremote'], False, True),
    (['-noverify', '-Xfuture'], True, True),
    (['-noverify', '-Xverify'], True, True),
]
for arguments, local, remote in verification_cases:
    result = subprocess.run([str(java), '-XX:+UnlockDiagnosticVMOptions', *arguments,
                             '-XX:+PrintFlagsFinal', '-version'], env=environment,
                            capture_output=True, text=True, timeout=10,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    flags = dict(re.findall(r'^\s*bool\s+(BytecodeVerification(?:Local|Remote))\s*=\s*(true|false)\b',
                            result.stdout, re.MULTILINE))
    expected = {'BytecodeVerificationLocal': str(local).lower(), 'BytecodeVerificationRemote': str(remote).lower()}
    if result.returncode or flags != expected:
        raise RuntimeError('Owned HotSpot verification flag probe failed; unsupported runtime or unexpected option ordering')
print('PASS 10 actual HotSpot verification-selector/default/launcher-alias probes; no application or agent loaded')

run(['@'+str(argument_file)], 'quoted fixture marker')
run(['@'+str(argument_file), '-Droot.marker=application-tail'], 'quoted fixture marker')
run(['-cp', str(fixture), 'RootLaunchLexerFixture'], 'environment marker',
    {'JAVA_TOOL_OPTIONS': '-Droot.marker="environment marker"'})
run(['-cp', str(fixture), 'RootLaunchLexerFixture'], 'JDK marker',
    {'JDK_JAVA_OPTIONS': '-Droot.marker="JDK marker"'})
prepended_file = fixture / 'prepended.args'
prepended_file.write_text('-Droot.marker="JDK file marker"\n', encoding='ascii')
run(['-cp', str(fixture), 'RootLaunchLexerFixture'], 'JDK file marker',
    {'JDK_JAVA_OPTIONS': '"@'+prepended_file.as_posix()+'"'})
run(['-cp', str(fixture), '-Droot.marker=visible-override', 'RootLaunchLexerFixture'], 'visible-override',
    {'JDK_JAVA_OPTIONS': '-Droot.marker=prepended'})
run(['-Droot.marker=classpath-environment', 'RootLaunchLexerFixture'], 'classpath-environment', {'CLASSPATH':str(fixture)})
run(['-cp', str(fixture), '-Droot.marker=classpath-override', 'RootLaunchLexerFixture'], 'classpath-override', {'CLASSPATH':str(fixture/'missing-environment.jar')})
run(['-Djava.class.path='+str(fixture), '-Droot.marker=classpath-property', 'RootLaunchLexerFixture'], 'classpath-property', {'CLASSPATH':str(fixture/'missing-environment.jar')})
run(['-cp', str(fixture/'missing-first.jar'), '-Djava.class.path='+str(fixture), '-Droot.marker=classpath-last-property', 'RootLaunchLexerFixture'], 'classpath-last-property')
run(['-Djava.class.path='+str(fixture/'missing-first.jar'), '-cp',str(fixture), '-Droot.marker=classpath-last-option', 'RootLaunchLexerFixture'], 'classpath-last-option')
# Wildcard expansion belongs to launcher class-path selectors and CLASSPATH,
# not to the literal java.class.path property or module/boot paths.
owned_wildcard = fixture / 'owned-wildcard'
owned_wildcard.mkdir(exist_ok=True)
owned_jar = owned_wildcard / 'owned.jar'
with zipfile.ZipFile(owned_jar, 'w') as archive:
    archive.writestr('RootLaunchLexerFixture.class', (fixture/'RootLaunchLexerFixture.class').read_bytes())
wild_path = str(owned_wildcard/'*')
run(['-cp', wild_path, '-Droot.marker=wildcard', 'RootLaunchLexerFixture'], 'wildcard')
run(['-Droot.marker=wildcard-env', 'RootLaunchLexerFixture'], 'wildcard-env', {'CLASSPATH': wild_path})
run(['-Droot.marker=wildcard-prepended', 'RootLaunchLexerFixture'], 'wildcard-prepended', {'JDK_JAVA_OPTIONS': '-cp "'+wild_path+'"'})
wild_args = fixture / 'owned-wildcard.args'
wild_args.write_text('-cp\n"'+wild_path.replace('\\', '/')+'"\n-Droot.marker=wildcard-args\nRootLaunchLexerFixture\n', encoding='utf-8')
run(['@'+str(wild_args)], 'wildcard-args')
property_wild = subprocess.run([str(java), '-Djava.class.path='+wild_path, 'RootLaunchLexerFixture'], env=environment, capture_output=True, text=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
if property_wild.returncode == 0 or 'ClassNotFoundException: RootLaunchLexerFixture' not in property_wild.stderr:
    raise RuntimeError('Literal class-path property unexpectedly expanded wildcard or failed for another reason')
for extension, expands in (('.JAR', True), ('.JaR', False), ('.zip', False)):
    renamed = owned_jar.with_suffix(extension)
    owned_jar.rename(renamed)
    try:
        if expands:
            run(['-cp', wild_path, '-Droot.marker=wildcard-case', 'RootLaunchLexerFixture'], 'wildcard-case')
        else:
            negative = subprocess.run([str(java), '-cp', wild_path, 'RootLaunchLexerFixture'], env=environment, capture_output=True, text=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
            if negative.returncode == 0 or 'ClassNotFoundException: RootLaunchLexerFixture' not in negative.stderr:
                raise RuntimeError('Wildcard suffix negative failed for an unexpected reason')
    finally:
        renamed.rename(owned_jar)
print('PASS actual Java wildcard selector/environment/argument-file behavior and exact JAR suffixes; literal property negative; owned marker only')
print('PASS actual Java class-path environment/property/option precedence; owned marker only')
print('PASS actual Java argument-file, application-tail, environment/prepended-file syntax and option order; owned marker only')

# A separate laboratory target simply sleeps. Native-thread tests use it as
# an owned disposable JVM. Instruction-position tests separately run a harmless
# private spin loop; registered-entry fixtures remain suspended.
cache_constants = [utf('RootCacheFixture'), one(7, 1), utf('java/lang/Object'), one(7, 3),
    utf('main'), utf('([Ljava/lang/String;)V'), utf('Code'), utf('java/lang/Thread'), one(7, 8),
    utf('sleep'), utf('(J)V'), pair(12, 10, 11), pair(10, 9, 12), b'\x05'+struct.pack('>Q', 30000)]
sleep_code = bytes.fromhex('14000eb8000db1')
sleep_attribute = u2(2)+u2(1)+u4(len(sleep_code))+sleep_code+u2(0)+u2(0)
sleep_method = u2(9)+u2(5)+u2(6)+u2(1)+u2(7)+u4(len(sleep_attribute))+sleep_attribute
sleep_blob = bytes.fromhex('cafebabe00000034')+u2(16)+b''.join(cache_constants)
sleep_blob += u2(0x21)+u2(2)+u2(4)+u2(0)+u2(0)+u2(1)+sleep_method+u2(0)
(fixture / 'RootCacheFixture.class').write_bytes(sleep_blob)

# Verify the exact split-literal class used by the native archive tests. The
# verifier loads the class but never invokes payload(), decodes it, or loads
# the inert native bytes. This requires only a JRE, not javac or an agent.
exported = subprocess.run([str(root/'build-ninja/JvmLiteralTests.exe'), '--export-fixture', str(fixture)],
    capture_output=True, text=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
if exported.returncode:
    raise RuntimeError('Owned literal fixture export failed')
literal_constants = [utf('RootLiteralVerifier'), one(7,1), utf('java/lang/Object'), one(7,3),
    utf('main'), utf('([Ljava/lang/String;)V'), utf('Code'), utf('java/lang/Class'), one(7,8),
    utf('forName'), utf('(Ljava/lang/String;)Ljava/lang/Class;'), pair(12,10,11), pair(10,9,12),
    utf('fixture.HiddenBuilderPayload'), one(8,14)]
literal_code = bytes.fromhex('120fb8000d57b1')
literal_attribute = u2(1)+u2(1)+u4(len(literal_code))+literal_code+u2(0)+u2(0)
literal_method = u2(9)+u2(5)+u2(6)+u2(1)+u2(7)+u4(len(literal_attribute))+literal_attribute
literal_blob = bytes.fromhex('cafebabe00000034')+u2(len(literal_constants)+1)+b''.join(literal_constants)
literal_blob += u2(0x21)+u2(2)+u2(4)+u2(0)+u2(0)+u2(1)+literal_method+u2(0)
(fixture/'RootLiteralVerifier.class').write_bytes(literal_blob)
run(['-Xverify:all','-cp',str(fixture),'RootLiteralVerifier'],'')
print('PASS actual JVM full verification of owned split-literal helper class; payload method and native bytes never executed')
