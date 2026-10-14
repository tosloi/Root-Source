import pathlib,struct,re,json
p=pathlib.Path('mc scanner/analysis/doomsday/decoded');data=(p/'c.bin').read_bytes();pos=0;info=[]
needle=pathlib.Path('mc scanner/build-ninja/native-loader-start.bin').read_bytes()
for i in range(3):
 kind,size=struct.unpack_from('>BI',data,pos);pos+=5;blob=data[pos:pos+size];pos+=size
 name='native-'+str(kind)+'.bin';(p/name).write_bytes(blob)
 hits=[s.decode('ascii') for s in re.findall(rb'[\x20-\x7e]{7,}',blob) if any(t in s.lower() for t in [b'thread',b'process',b'virtual',b'jni',b'jvm',b'attach'])]
 info.append(dict(kind=kind,size=size,observed_code_offset=blob.find(needle),strings=hits[:30]))
print(json.dumps(info,indent=2)); print('remaining',len(data)-pos)
(p/'native-summary.json').write_text(json.dumps(info,indent=2))
