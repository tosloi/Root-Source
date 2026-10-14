"""Extract serialized supporting libraries as data; never load them."""
import hashlib
import json
import pathlib
import re
import struct

root = pathlib.Path(__file__).resolve().parent / 'decoded'
data = (root / 'b.bin').read_bytes()
pos = 0
records = []
for index in range(8):
    length, = struct.unpack_from('>H', data, pos)
    pos += 2
    name = data[pos:pos + length].decode('ascii')
    pos += length
    size, = struct.unpack_from('>I', data, pos)
    pos += 4
    if not re.fullmatch(r'[A-Za-z0-9_]+', name) or size > len(data) - pos:
        raise ValueError('Invalid library record')
    blob = data[pos:pos + size]
    pos += size
    (root / (name + '.bin')).write_bytes(blob)
    records.append(dict(name=name, size=size, magic=blob[:4].hex(),
                        sha256=hashlib.sha256(blob).hexdigest()))
assert pos == len(data), 'Unexpected trailing records'
(root / 'libraries.json').write_text(json.dumps(records, indent=2))
print(json.dumps(records, indent=2))
