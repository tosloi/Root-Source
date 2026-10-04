from pathlib import Path
from PIL import Image,ImageDraw
paths=[[(12,3),(12,21)],[(12,10),(7,6),(4,6)],[(12,10),(17,6),(20,6)],[(12,14),(6,18),(6,21)],[(12,14),(18,18),(18,21)]]
svgpaths=''.join('<path d="M'+' L'.join(f'{x} {y}' for x,y in points)+'"/>' for points in paths)
svg=f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#f3f3f3" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{svgpaths}</svg>'
Path('assets/root-mark.svg').write_text(svg)
im=Image.new('RGBA',(1024,1024),(0,0,0,0));d=ImageDraw.Draw(im);d.rounded_rectangle((0,0,1023,1023),radius=220,fill='#101010')
for path in paths:
 points=[(192+x/24*640,128+y/24*768) for x,y in path];w=52
 d.line(points,fill='#f3f3f3',width=w,joint='curve')
 for x,y in points:d.ellipse((x-w/2,y-w/2,x+w/2,y+w/2),fill='#f3f3f3')
im=im.resize((256,256),Image.Resampling.LANCZOS);im.save('assets/root-icon.png');im.save('assets/root.ico',sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
p=Path('src/pbs.rc');p.write_text(p.read_text().replace('../assets/pbs.ico','../assets/root.ico'))
p=Path('src/report/report.html');s=p.read_text(encoding="utf-8");import re
s=re.sub(r'<symbol id="box".*?</symbol>',f'<symbol id="box" viewBox="0 0 24 24">{svgpaths}</symbol>',s)
s=s.replace('</title>','</title>\n<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,'+__import__('urllib.parse',fromlist=['quote']).quote(svg)+'">',1)
p.write_text(s,encoding='utf-8')

