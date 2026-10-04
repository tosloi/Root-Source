from PIL import Image
from pathlib import Path
import struct
im=Image.open('assets/summer-oak.png').convert('RGBA')
Path('assets/summer-oak.rgba').write_bytes(struct.pack('<II',*im.size)+im.tobytes())
p=Path('src/pbs.rc');p.write_text(p.read_text().replace('../assets/tree-scene/root-tree.rgba','../assets/summer-oak.rgba'))
