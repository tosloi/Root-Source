import zipfile,lzma,struct,pathlib
out=pathlib.Path('mc scanner/analysis/doomsday/decoded');out.mkdir(exist_ok=True)
with zipfile.ZipFile(r'C:/Users/king of bloom/Downloads/doomsday client/vek2ne81loh.jar') as z:
 for name,key in [('a',-8461988079585481081),('b',-4062297973245990737),('c',-1083759330220665782)]:
  raw=z.read('net/java/'+name); k=struct.pack('>q',key); data=bytes(v^k[i%8] for i,v in enumerate(raw)); print(name,data[:13].hex())
  dec=lzma.decompress(data,format=lzma.FORMAT_ALONE); (out/(name+'.bin')).write_bytes(dec);print('decoded',len(dec),dec[:16].hex())
  if name=='a':
   pos=0; count=0
   with zipfile.ZipFile(out/'classes.jar','w') as target:
    while pos<len(dec):
     n=struct.unpack_from('>H',dec,pos)[0];pos+=2;cls=dec[pos:pos+n].decode('utf-8');pos+=n
     size=struct.unpack_from('>I',dec,pos)[0];pos+=4;b=dec[pos:pos+size];pos+=size
     assert b.startswith(bytes.fromhex('CAFEBABE')) and pos<=len(dec)
     target.writestr(cls.replace('.','/')+'.class',b);count+=1
   print('classes',count)
