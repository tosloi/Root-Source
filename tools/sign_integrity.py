"""Seal a linked Root build using a non-exportable, user-scoped Windows CNG key.
Only the public key and signature are distributed; never export a private key.
"""
import argparse,ctypes,hashlib,struct,re
from ctypes import wintypes as w
from pathlib import Path
MAGIC=b'ROOT_INTEGRITY1\0'
FOOTER=struct.Struct('<16sIQ32s64s')
KEY_NAME='RootScanner.LocalBuildIntegrity.v1'
n=ctypes.WinDLL('ncrypt.dll');H=ctypes.c_size_t;B=ctypes.POINTER(ctypes.c_ubyte)
def bind(name,args):
 f=getattr(n,name);f.argtypes=args;f.restype=ctypes.c_long;return f
open_provider=bind('NCryptOpenStorageProvider',[ctypes.POINTER(H),w.LPCWSTR,w.DWORD])
open_key=bind('NCryptOpenKey',[H,ctypes.POINTER(H),w.LPCWSTR,w.DWORD,w.DWORD])
create_key=bind('NCryptCreatePersistedKey',[H,ctypes.POINTER(H),w.LPCWSTR,w.LPCWSTR,w.DWORD,w.DWORD])
get_property=bind('NCryptGetProperty',[H,w.LPCWSTR,B,w.DWORD,ctypes.POINTER(w.DWORD),w.DWORD])
finalize=bind('NCryptFinalizeKey',[H,w.DWORD]);free=bind('NCryptFreeObject',[H])
export=bind('NCryptExportKey',[H,H,w.LPCWSTR,ctypes.c_void_p,B,w.DWORD,ctypes.POINTER(w.DWORD),w.DWORD])
sign=bind('NCryptSignHash',[H,ctypes.c_void_p,B,w.DWORD,B,w.DWORD,ctypes.POINTER(w.DWORD),w.DWORD])
def checked(status):
 if status:raise RuntimeError('Windows signing operation failed: '+hex(status&0xffffffff))
def key():
 provider=H();private=H();checked(open_provider(ctypes.byref(provider),'Microsoft Software Key Storage Provider',0))
 status=open_key(provider,ctypes.byref(private),KEY_NAME,0,0)
 if status:
  if status&0xffffffff!=0x80090016:free(provider);checked(status)
  checked(create_key(provider,ctypes.byref(private),'ECDSA_P256',KEY_NAME,0,0));checked(finalize(private,0))
 return provider,private

def public(private):
 size=w.DWORD();checked(export(private,0,'ECCPUBLICBLOB',None,None,0,ctypes.byref(size),0))
 out=(ctypes.c_ubyte*size.value)();checked(export(private,0,'ECCPUBLICBLOB',None,out,size.value,ctypes.byref(size),0));return bytes(out)
def verify_seal(path,header):
 raw=path.read_bytes()
 if len(raw)<FOOTER.size:raise RuntimeError('Build seal missing')
 magic,version,prefix,digest,signature=FOOTER.unpack(raw[-FOOTER.size:])
 if magic!=MAGIC or version!=1 or prefix!=len(raw)-FOOTER.size or hashlib.sha256(raw[:prefix]).digest()!=digest:raise RuntimeError('Build seal or executable digest mismatch')
 match=re.search(r'BuildPublicKey=\{([^}]+)\}',header.read_text())
 if not match:raise RuntimeError('Trusted public key header missing')
 blob=bytes(int(v) for v in match.group(1).split(','))
 if len(blob)!=72:raise RuntimeError('Trusted public key malformed')
 bcrypt=ctypes.WinDLL('bcrypt.dll')
 def api(name,args):
  f=getattr(bcrypt,name);f.argtypes=args;f.restype=ctypes.c_long;return f
 op=api('BCryptOpenAlgorithmProvider',[ctypes.POINTER(H),w.LPCWSTR,w.LPCWSTR,w.DWORD])
 imp=api('BCryptImportKeyPair',[H,H,w.LPCWSTR,ctypes.POINTER(H),B,w.DWORD,w.DWORD])
 check=api('BCryptVerifySignature',[H,ctypes.c_void_p,B,w.DWORD,B,w.DWORD,w.DWORD])
 destroy=api('BCryptDestroyKey',[H]);close=api('BCryptCloseAlgorithmProvider',[H,w.DWORD])
 alg=H();key=H();checked(op(ctypes.byref(alg),'ECDSA_P256',None,0))
 try:
  pub=(ctypes.c_ubyte*72).from_buffer_copy(blob);checked(imp(alg,0,'ECCPUBLICBLOB',ctypes.byref(key),pub,72,0))
  payload=hashlib.sha256(raw[-FOOTER.size:-64]).digest();hashed=(ctypes.c_ubyte*32).from_buffer_copy(payload);sig=(ctypes.c_ubyte*64).from_buffer_copy(signature)
  checked(check(key,None,hashed,32,sig,64,0))
 finally:
  if key.value:destroy(key)
  close(alg,0)
 print('PASS independently verified executable build seal:',path.name)

def main():
 p=argparse.ArgumentParser();p.add_argument('--prepare',type=Path);p.add_argument('--stamp',type=Path);p.add_argument('--header',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
 if a.verify:
  if not a.header:p.error("--verify requires a trusted --header")
  verify_seal(a.verify,a.header);return
 provider,private=key()
 try:
  policy=(ctypes.c_ubyte*4)();returned=w.DWORD()
  checked(get_property(private,'Export Policy',policy,4,ctypes.byref(returned),0))
  if returned.value!=4 or bytes(policy)!=bytes(4):raise RuntimeError('Build signing key must be non-exportable')
  blob=public(private)
  header='#pragma once\n#include <array>\nnamespace protection { inline constexpr std::array<unsigned char,72> BuildPublicKey={'+','.join(str(v) for v in blob)+'}; }\n'
  if len(blob)!=72:raise RuntimeError('Unexpected build key type')
  if a.prepare:
   a.prepare.parent.mkdir(parents=True,exist_ok=True)
   if not a.prepare.exists() or a.prepare.read_text()!=header:a.prepare.write_text(header)
  if a.stamp:
   if not a.header or a.header.read_text()!=header:raise RuntimeError('Compiled public-key header does not match this signing identity')
   raw=a.stamp.read_bytes()
   if len(raw)>=FOOTER.size and raw[-FOOTER.size:-FOOTER.size+16]==MAGIC:
    _,version,size,_,_=FOOTER.unpack(raw[-FOOTER.size:])
    if version!=1 or size!=len(raw)-FOOTER.size:raise RuntimeError('Invalid existing build seal')
    raw=raw[:size]
   digest=hashlib.sha256(raw).digest();payload=struct.pack('<16sIQ32s',MAGIC,1,len(raw),digest)
   hashed=hashlib.sha256(payload).digest();source=(ctypes.c_ubyte*32).from_buffer_copy(hashed);sig=(ctypes.c_ubyte*64)();size=w.DWORD()
   checked(sign(private,None,source,32,sig,64,ctypes.byref(size),0))
   if size.value!=64:raise RuntimeError('Unexpected build signature length')
   a.stamp.write_bytes(raw+payload+bytes(sig));print('Sealed build:',a.stamp.name,'public key',hashlib.sha256(blob).hexdigest())
 finally:free(private);free(provider)
if __name__=='__main__':main()
