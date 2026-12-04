"""Controlled loader fixture: no network, injection, or game modifications."""
from pathlib import Path
import subprocess
import zipfile

root = Path(__file__).resolve().parents[1]
work = root / 'build' / 'runtime-java'
work.mkdir(parents=True, exist_ok=True)
(work / 'empty-instance').mkdir(exist_ok=True)
(work / 'Payload.java').write_text('public class Payload { public static String value() { return "fixture"; } }')
(work / 'LateLoader.java').write_text('''
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.io.BufferedReader;
import java.io.InputStreamReader;
public class LateLoader {
    public static void main(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
        System.out.println("READY"); System.out.flush(); input.readLine();
        var loader = new URLClassLoader(new java.net.URL[]{Path.of(args[0]).toUri().toURL()}, null);
        var type = loader.loadClass("Payload");
        System.out.println(type.getMethod("value").invoke(null)); System.out.flush(); input.readLine();
        loader.close();
        System.out.println(type.getMethod("value").invoke(null)); System.out.flush(); input.readLine();
    }
}
''')
subprocess.run(['javac', '-d', str(work), str(work / 'Payload.java'), str(work / 'LateLoader.java')], check=True)
# Static loader evidence remains inspectable independently of secondary JAR handles.
static = work / 'static-instance' / 'mods'
static.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(static / 'loader.jar', 'w') as jar:
    jar.write(work / 'LateLoader.class', 'LateLoader.class')
(work / 'TextOnly.java').write_text('''public class TextOnly {
    public static final String A="java/net/URLClassLoader";
    public static final String B="loadClass";
    public static final String C="newInstance";
}''')
subprocess.run(['javac', '-d', str(work), str(work / 'TextOnly.java')], check=True)
with zipfile.ZipFile(static / 'text-only.jar', 'w') as jar:
    jar.write(work / 'TextOnly.class', 'TextOnly.class')
result = subprocess.run([str(root / 'build/Release/ModTests.exe'), '--inspect', str(static.parent)],
                        cwd=root, check=True, capture_output=True, text=True, timeout=45)
reviews = [line for line in result.stdout.splitlines() if 'Secondary code loading capability (review)' in line]
assert len(reviews) == 1 and 'loader.jar' in reviews[0], result.stdout
print('PASS real compiled loader reviewed; identical API names as plain text do not trigger the loader rule.')
archive = work / 'secondary.jar'
with zipfile.ZipFile(archive, 'w') as jar:
    jar.write(work / 'Payload.class', 'Payload.class')
    # Harmless class under a known rule's archive entry tests positive classification.
    jar.write(work / 'Payload.class', 'com/arctic/yourmod/Fixture.class')
    # Harmless metadata exercises an existing review rule; never used as an agent.
    jar.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\nPremain-Class: Payload\nCan-Retransform-Classes: true\n\n')
child = subprocess.Popen(['java', '-cp', str(work), 'LateLoader', str(archive)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
test = root / 'build' / 'Release' / 'RuntimeJarTests.exe'
retained = None
try:
    assert child.stdout.readline().strip() == 'READY'
    subprocess.run([str(test), str(child.pid), str(archive), 'absent'], cwd=root, check=True, timeout=30)
    child.stdin.write('load\n'); child.stdin.flush()
    assert child.stdout.readline().strip() == 'fixture'
    subprocess.run([str(test), str(child.pid), str(archive), 'present'], cwd=root, check=True, timeout=45)
    retained = subprocess.Popen([str(test), str(child.pid), str(archive), 'retained'], cwd=root,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert retained.stdout.readline().strip() == 'CAPTURED'
    child.stdin.write('close\n'); child.stdin.flush()
    assert child.stdout.readline().strip() == 'fixture'
    output, _ = retained.communicate('scan\n', timeout=45)
    assert retained.returncode == 0, output
    print('PASS early snapshot retains analyzable JAR path after Java closes its loader.')
    subprocess.run([str(test), str(child.pid), str(archive), 'absent'], cwd=root, check=True, timeout=30)
    child.stdin.write('exit\n'); child.stdin.flush()
    assert child.wait(timeout=10) == 0
    print('PASS Java 21: late-loaded JAR analyzed while open; closed JAR absent despite class remaining callable.')
finally:
    if retained is not None and retained.poll() is None:
        retained.terminate()
        retained.wait(timeout=10)
    if child.poll() is None:
        child.terminate()
        child.wait(timeout=10)
