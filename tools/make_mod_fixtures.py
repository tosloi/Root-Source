from pathlib import Path
import struct,zipfile,io
root=Path('build/mod-fixture/mods');root.mkdir(parents=True,exist_ok=True)
def cls(name,strings=()):
    values=[name,'java/lang/Object',*strings]
    pool=b''
    for s in values:
        b=s.encode();pool+=b'\x01'+struct.pack('>H',len(b))+b
    a=len(values)+1;b=a+1
    pool+=b'\x07\x00\x01\x07\x00\x02'
    return struct.pack('>IHHH',0xcafebabe,0,61,len(values)+3)+pool+struct.pack('>HHHHHHH',0x21,a,b,0,0,0,0)
def jar(entries):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('fabric.mod.json','{"id":"pbs_fixture"}')
        for name,data in entries:z.writestr(name,data)
    return stream.getvalue()
(root/'clean.jar').write_bytes(jar([('example/OrdinaryMod.class',cls('example/OrdinaryMod',['hello world']))]))
(root/'obf.jar').write_bytes(jar([(f'p/{chr(97+i//26)}{chr(97+i%26)}.class',cls('p/Test',['AimAssist'] if i==0 else [])) for i in range(30)]))
(root/'nested.jar').write_bytes(jar([('inside.jar',jar([('example/Sample.class',cls('example/Sample',['AimAssist']))]))]))
(root/'invalid.jar').write_bytes(b'not a zip')
