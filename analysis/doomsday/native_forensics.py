"""Read-only sample analysis. Decode data without invoking sample code."""
import json
import lzma
import pathlib
import struct
import zipfile

root = pathlib.Path(__file__).resolve().parent
out = root / 'decoded'
mask = (1 << 64) - 1
seed = 6074001001750140548
table = []
for _ in range(256):
    for _ in range(31):
        seed ^= seed >> 7
        seed = (seed ^ (seed << 11)) & mask
        seed ^= seed >> 10
    table.append(seed)

def resource_key(name):
    h = -4953706369002393500 & mask
    for b in name.encode():
        h = ((h * 7664345821815920749) & mask) ^ table[b]
    return h.to_bytes(8, 'big')

with zipfile.ZipFile(pathlib.Path.home() / 'Downloads/doomsday client/vek2ne81loh.jar') as z:
    for name in ['a', 'b', 'c', 'd', 'e']:
        key = resource_key('/net/java/' + name)
        raw = z.read('net/java/' + name)
        decoded = lzma.decompress(bytes(b ^ key[i % 8] for i, b in enumerate(raw)), format=lzma.FORMAT_ALONE)
        target = out / (name + '.bin')
        if target.exists():
            assert target.read_bytes() == decoded
        else:
            target.write_bytes(decoded)
        print(name, len(decoded), decoded[:24].hex())

# Map PE RVAs to file offsets; inspect encrypted import names referenced by
# the helper's initialization routine (RVA 0x134f). This is not emulation.
pe = (out / 'dll_x86_64.bin').read_bytes()
nt, = struct.unpack_from('<I', pe, 0x3c)
sections, = struct.unpack_from('<H', pe, nt + 6)
optional_size, = struct.unpack_from('<H', pe, nt + 20)
def at(rva, size):
    for index in range(sections):
        offset = nt + 24 + optional_size + index * 40
        vs, va, rawsize, raw = struct.unpack_from('<IIII', pe, offset + 8)
        if va <= rva and rva + size <= va + rawsize:
            return pe[raw + rva - va:raw + rva - va + size]
    raise ValueError('Unmapped RVA')

key = at(0x20c3, 16)
records = []
for offset, length, slot in [(0,12,None),(12,12,0x3000),(24,11,0x3010),
                             (35,14,0x3008),(49,11,0x3018),(60,8,0x3020),(68,11,0x3028)]:
    name = bytes(b ^ key[(offset + i) % 16] for i, b in enumerate(at(0x2000 + offset, length))).decode('ascii')
    records.append(dict(name=name, encrypted_rva=hex(0x2000 + offset),
                        function_pointer_rva=hex(slot) if slot else None))
(root / 'helper-resolved-imports.json').write_text(json.dumps(records, indent=2))
print(json.dumps(records, indent=2))

# A COFF data container lets the installed disassembler inspect raw x64 bytes.
# No entrypoint, linking, execution, or process attachment is performed.
blob = (out / 'native-2.bin').read_bytes()
coff = struct.pack('<HHIIIHH', 0x8664, 1, 0, 0, 0, 0, 0)
coff += struct.pack('<8sIIIIIIHHI', b'.text', 0, 0, len(blob), 60, 0, 0, 0, 0, 0x60000020)
(out / 'native-x64-inspection.obj').write_bytes(coff + blob)
sentinel = blob.find(bytes.fromhex('ffeeddccbbaa9988'), 0, 2048)
metadata = dict(sentinel_offset=sentinel, payload_size=len(blob),
                metadata_marker_offset=blob.find(b'SHELLCODE_DATA__SHELLCODE_DATA__'))
if sentinel >= 0:
    fields = struct.unpack_from('<5Q', blob, sentinel)
    metadata['header_fields'] = [hex(v) for v in fields]
    metadata['entrypoint_offset'] = sentinel + 40 + fields[1] + fields[4]
(root / 'native-layout.json').write_text(json.dumps(metadata, indent=2))
print(json.dumps(metadata, indent=2))
