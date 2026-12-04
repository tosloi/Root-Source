"""A harmless agent runs only in a JVM created by this harness; no game target."""
import ctypes, ctypes.wintypes as w, hashlib, json, os, pathlib, subprocess, sys, time
root=pathlib.Path(sys.argv[1]).resolve();java=pathlib.Path(sys.argv[2]).resolve();jdk=pathlib.Path(sys.argv[3]).resolve();scan=pathlib.Path(sys.argv[4]).resolve()
agent=root/'java-agent-fixture'/'RootOwnedAgent.jar';classes=root/'java-agent-fixture'/'classes';fixture=root/'java-fixture'
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.CreateJobObjectW.argtypes=[ctypes.c_void_p,w.LPCWSTR];k.CreateJobObjectW.restype=w.HANDLE
k.SetInformationJobObject.argtypes=[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD];k.SetInformationJobObject.restype=w.BOOL
k.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE];k.AssignProcessToJobObject.restype=w.BOOL
k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
job=k.CreateJobObjectW(None,None);limits=ctypes.create_string_buffer(144);ctypes.c_uint32.from_buffer(limits,16).value=0x2000
assert job and k.SetInformationJobObject(job,9,limits,144),'kill-on-close job'
env=os.environ.copy()
for key in ('JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','JDK_JAVA_OPTIONS','CLASSPATH','JAVA_HOME','ROOT_JCMD_PATH'):env.pop(key,None)
target=controller=scanner=None
try:
 target=subprocess.Popen([str(java),'-cp',str(fixture),'RootCacheFixture'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
 assert k.AssignProcessToJobObject(job,int(target._handle))
 time.sleep(.5);assert target.poll() is None
 ready=root/f'owned-attach-ready-{target.pid}-{time.time_ns()}.json';assert not ready.exists()
 controller=subprocess.Popen([str(jdk),'--add-modules','jdk.attach','-cp',str(classes),'RootOwnedAttach',str(target.pid),str(agent),'array|'+str(ready)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
 assert k.AssignProcessToJobObject(job,int(controller._handle));output,errors=controller.communicate(timeout=25)
 (root/'owned-attach-controller.txt').write_bytes(output+errors)
 assert controller.returncode==0 and ready.exists(),'owned attach/agent completion'
 proof=json.loads(ready.read_text());assert proof['pid']==target.pid and proof['value']==41 and not proof['payload_file_written']
 scanner=subprocess.Popen([str(scan),str(target.pid),str(root/'owned-attach-results.html')],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
 assert k.AssignProcessToJobObject(job,int(scanner._handle));output,errors=scanner.communicate(timeout=180)
 text=(output+errors).decode('utf-8',errors='replace');(root/'owned-attach-scan.txt').write_text(text,encoding='utf-8')
 assert scanner.returncode==0,'current scan runner completion'
 result={'method':'dynamic Java-agent attach and in-memory class definition','owned_target_pid':target.pid,'agent_execution':proof,'scan_completed':True,'scan_sha256':hashlib.sha256(scan.read_bytes()).hexdigest(),'agent_sha256':hashlib.sha256(agent.read_bytes()).hexdigest(),'finding_names':[line.split(' | ',1)[0] for line in text.splitlines() if ' | ' in line],'scope':'Harmless class returns 41; original source and generated class are not a cheat. Global findings do not identify the attach action. No supplied client executed.'}
 (root/'owned-attach-method-proof.json').write_text(json.dumps(result,indent=2));print(json.dumps({'method':result['method'],'fixture_value':41,'scan_completed':True,'finding_names':result['finding_names']}))
finally:
 for process in (scanner,controller,target):
  if process is not None and process.poll() is None:process.kill();process.wait(timeout=5)
 k.CloseHandle(job)
