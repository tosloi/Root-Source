"""Static native inspection helpers. No payload execution or emulation."""
import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / 'tool-deps'))
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

blob = (ROOT / 'decoded/native-2.bin').read_bytes()
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.skipdata = True

def instructions(start, end):
    return list(decoder.disasm(blob[start:end], start))

def format_instruction(i):
    return f'{i.address:06x}: {i.mnemonic:8} {i.op_str}'

def decode_windows_string(argument):
    offset, length = argument >> 12, argument & 0xfff
    key = blob[0x49f6c:0x49f6c + 16]
    data = blob[0x49f7d + offset:0x49f7d + offset + length]
    assert len(data) == length
    return bytes(b ^ key[(offset+i) & 15] for i,b in enumerate(data)).decode('ascii')

def windows_strings():
    starts = [m.start() for m in re.finditer(bytes.fromhex('f30f1efa'), blob[:0x47000])]
    result = []
    for start,end in zip(starts,starts[1:]+[0x47000]):
        sequence = instructions(start,end)
        for index,i in enumerate(sequence):
            if i.mnemonic == 'call' and i.op_str == '0x2f111':
                value = None
                for previous in reversed(sequence[max(0,index-20):index]):
                    match = re.fullmatch(r'edi, (0x[0-9a-f]+|[0-9]+)', previous.op_str)
                    if previous.mnemonic == 'mov' and match:
                        value = int(match.group(1),0)
                        break
                if value is not None:
                    try:
                        text = decode_windows_string(value)
                    except (UnicodeDecodeError,AssertionError):
                        continue
                    result.append(dict(function=hex(start),call=hex(i.address),argument=hex(value),text=text,
                        following=[format_instruction(j) for j in sequence[index+1:index+14]]))
    (ROOT/'native-windows-strings.json').write_text(json.dumps(result,indent=2))
    slots = {}
    for row in result:
        if row['function'] != '0x2f3f4':
            continue
        for line in row['following']:
            match = re.search(r'mov\s+qword ptr \[r12 \+ (0x[0-9a-f]+)\], rax$',line)
            if match:
                slot = match.group(1)
                if slot in slots:
                    assert slots[slot]['name'] == row['text']
                slots[slot] = dict(name=row['text'],decoder_call=row['call'],store=line)
                break
    (ROOT/'native-api-slots.json').write_text(json.dumps(slots,indent=2))
    print('Decoded Windows names:',len(result),'mapped pointer slots:',len(slots))
    # Generalize only the independently inspected offset/length XOR decoder form.
    decoders = {}
    for match in re.finditer(bytes.fromhex('4889f089fa81e7ff0f0000c1ea0c'),blob[:0x47000]):
        start = match.start()
        key = cipher = None
        for instruction in instructions(start,start+0x30):
            lea = re.fullmatch(r'(r9|r10), \[rip \+ (0x[0-9a-f]+)\]',instruction.op_str)
            if instruction.mnemonic == 'lea' and lea:
                address = instruction.address + instruction.size + int(lea.group(2),16)
                if lea.group(1) == 'r9': key = address
                else: cipher = address
        if key is not None and cipher is not None:
            decoders[start] = (key,cipher)
    decoded = []
    for start,end in zip(starts,starts[1:]+[0x47000]):
        sequence = instructions(start,end)
        for index,i in enumerate(sequence):
            if i.mnemonic not in ('call','jmp') or not i.op_str.startswith('0x'):
                continue
            target = int(i.op_str,16)
            if target not in decoders:
                continue
            for previous in reversed(sequence[max(0,index-20):index]):
                match = re.fullmatch(r'edi, (0x[0-9a-f]+|[0-9]+)',previous.op_str)
                if previous.mnemonic == 'mov' and match:
                    value = int(match.group(1),0)
                    offset,length = value >> 12,value & 0xfff
                    key,cipher = decoders[target]
                    raw = blob[cipher+offset:cipher+offset+length]
                    try: text = bytes(b ^ blob[key+((offset+j)&15)] for j,b in enumerate(raw)).decode('ascii')
                    except (UnicodeDecodeError,IndexError): break
                    if len(raw)==length and all(c.isprintable() or c in '\r\n\t' for c in text):
                        decoded.append(dict(call=hex(i.address),function=hex(start),decoder=hex(target),text=text))
                    break
    (ROOT/'native-decoded-strings.json').write_text(json.dumps(decoded,indent=2))
    print('Decoder forms:',len(decoders),'statically recovered strings:',len(decoded))

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--range',nargs=2,type=lambda v:int(v,0))
    args = parser.parse_args()
    if args.range:
        print('\n'.join(format_instruction(i) for i in instructions(*args.range)))
    else:
        windows_strings()
