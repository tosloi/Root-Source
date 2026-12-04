"""Owned negative tests for the authenticated VMProtect compatibility record."""
import argparse,json,struct,subprocess,sys,hashlib
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--header',type=Path,required=True);a=p.parse_args()
source=a.exe.resolve();raw=source.read_bytes();footer=raw[-124:];prefix=raw[:-124]
if prefix[-32:-16]!=b'ROOT_VMP_IAT1\0\0\0':raise RuntimeError('Expected protected compatibility record')
size,count,iat,iat_size=struct.unpack_from('<IIII',prefix,len(prefix)-16)
start=len(prefix)-32-size
second=start+10+sum(struct.unpack_from('<HH',prefix,start+4))
vendor=start
for i in range(count):vendor+=10+sum(struct.unpack_from('<HH',prefix,vendor+4))
def patch(offset,fmt,value):
 b=bytearray(prefix);struct.pack_into(fmt,b,offset,value);return bytes(b)
cases=[('missing',prefix[:start]),
       ('oversize',patch(len(prefix)-16,'<I',1024*1024+1)),
       ('too_many_imports',patch(len(prefix)-12,'<I',8193)),
       ('iat_out_of_image',patch(len(prefix)-8,'<I',0xffffffff)),
       ('duplicate_slot',patch(second,'<I',struct.unpack_from('<I',prefix,start)[0])),
       ('outside_iat',patch(start,'<I',0)),
       ('dll_embedded_nul',patch(start+10,'<B',0)),
       ('invalid_vendor_region',patch(vendor+4,'<I',1))]
copy=source.parent/'Root-compat-negative.exe'
results=[]
try:
 for name,data in cases:
  copy.write_bytes(data)
  sign=subprocess.run([sys.executable,str(Path(__file__).resolve().parent/'sign_integrity.py'),'--stamp',str(copy),'--header',str(a.header.resolve())],capture_output=True,text=True,timeout=15)
  if sign.returncode:raise RuntimeError(sign.stderr)
  child=subprocess.run([str(copy),'--diagnose-integrity'],capture_output=True,timeout=45)
  if child.returncode!=20:raise RuntimeError(name+': expected compatibility rejection, got '+str(child.returncode))
  results.append(name);print('PASS signed compatibility rejection:',name,flush=True)
finally:
 if copy.exists():copy.unlink()
(source.parent/'compat-tests.json').write_text(json.dumps({'candidate_sha256':hashlib.sha256(raw).hexdigest(),'passed':results},indent=2)+'\n')
