"""Verify exact identity of ten preserved, original feature implementations."""
import base64, gzip, hashlib, io, json, pathlib, struct, subprocess, sys, zipfile
root=pathlib.Path(sys.argv[1]).resolve();scanner=pathlib.Path(sys.argv[2]).resolve();baseline='--baseline' in sys.argv;envelopes='--envelopes' in sys.argv
trigger='--trigger' in sys.argv
rows=json.loads((root/('reviewed-trigger-identities.json' if trigger else 'reviewed-aim-identities.json')).read_text());assert len(rows)==(4 if trigger else 10)
message='Known trigger module identified | ' if trigger else 'Known aiming module identified | '
results=[]
def archive(members):
 stream=io.BytesIO()
 with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as z:
  for name,data in members.items():z.writestr(name,data)
 return stream.getvalue()
def rename_class(data,internal):
 data=bytearray(data);count=int.from_bytes(data[8:10],'big');at=10;i=1;done=False
 while i<count:
  tag=data[at];at+=1
  if tag==1:
   size=int.from_bytes(data[at:at+2],'big');at+=2
   if data[at:at+size]==internal.encode():data[at+size-1]=ord('X') if data[at+size-1]!=ord('X') else ord('Y');done=True
   at+=size
  elif tag in (3,4,9,10,11,12,17,18):at+=4
  elif tag in (5,6):at+=8;i+=1
  elif tag in (7,8,16,19,20):at+=2
  elif tag==15:at+=3
  else:raise AssertionError(('constant tag',tag))
  i+=1
 assert done
 return bytes(data)
metadata=b'{"schemaVersion":1,"id":"root_owned_identity","version":"1"}'
for index,row in enumerate(rows):
 data=pathlib.Path(row['extracted']).read_bytes();assert hashlib.sha256(data).hexdigest()==row['class_sha256']
 wrapped=archive({'asset/random.data':data})
 cases={'original':(archive({'renamed.data':data}),True),'nested-renamed':(archive({'assets/data.bin':wrapped}),True),'changed-class':(archive({'renamed.data':rename_class(data,row['class'][:-6])}),False),'truncated':(archive({'renamed.data':data[:-1]}),False),'trailing-bytes':(archive({'renamed.data':data+b'\0'}),False)}
 if envelopes:
  cases={}
  for valid in (True,False):
   inner=archive({'renamed.data':data if valid else rename_class(data,row['class'][:-6])})
   bodies={'xor':bytes(b^0xa7 for b in inner),'hex':inner.hex().encode(),'base64-gzip':base64.b64encode(gzip.compress(inner,mtime=0)),'gzip-base64':gzip.compress(base64.b64encode(inner),mtime=0),'prefixed':b'ROOT-OWNED-CONTAINER\n'+inner}
   for route,body in bodies.items():cases[route+('-positive' if valid else '-negative')]=(archive({'assets/data.dat':body}),valid)
 for mode,(payload,positive) in cases.items():
  folder=root/('trigger-identity-cases' if trigger else 'aim-identity-cases')/str(index)/mode;(folder/'mods').mkdir(parents=True,exist_ok=True)
  # Metadata outside the candidate is only path discovery; identities are byte-based.
  with zipfile.ZipFile(io.BytesIO(payload)) as z:members={n:z.read(n) for n in z.namelist()}
  members['fabric.mod.json']=metadata;(folder/'mods'/'ordinary.jar').write_bytes(archive(members))
  run=subprocess.run([str(scanner),'--inspect',str(folder)],capture_output=True,text=True,timeout=60)
  (folder/('baseline-scan.txt' if baseline else 'scan.txt')).write_text(run.stdout+run.stderr,encoding='utf-8')
  hit=message in run.stdout
  assert run.returncode==0 and hit==(positive and not baseline),(index,mode,run.stdout,run.stderr)
  results.append({'class':row['class'],'case':mode,'identity_match':hit,'expected_positive':positive,'baseline':baseline})
(root/(('trigger' if trigger else 'aim')+('-envelope-identity-results.json' if envelopes else '-identity-baseline.json' if baseline else '-identity-results.json'))).write_text(json.dumps(results,indent=2))
print('PASS '+str(len(rows))+' original '+('trigger' if trigger else 'aiming')+' implementations, '+('five envelope routes with changed-class negatives' if envelopes else 'each original/nested-renamed positive and changed/truncated/trailing negative')+'; '+('baseline misses recorded' if baseline else 'updated identity detection verified')+'; class code not executed')
