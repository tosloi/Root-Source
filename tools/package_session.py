"""Pack a website-issued Root session into an unsigned scanner executable."""
import argparse
import json
import re
import struct
import time
from pathlib import Path
from urllib.parse import urlsplit
MAGIC = b'PBSSESSION01'
def pack(exe, config):
    if not exe.startswith(b'MZ'):
        raise ValueError('Input must be a Windows executable')
    if config.get('version') != 1:
        raise ValueError('Unsupported session version')
    for field,minimum,maximum in [('pin',6,12),('session_id',16,128),('upload_token',32,256)]:
        value=config.get(field,'')
        if not isinstance(value,str) or not minimum<=len(value)<=maximum or not re.fullmatch(r'[A-Za-z0-9_-]+',value):
            raise ValueError('Invalid '+field)
    url=urlsplit(config.get('api_origin',''))
    if url.scheme!='https' or not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in ('','/'):
        raise ValueError('api_origin must be an HTTPS origin')
    if not isinstance(config.get('expires_at'),int) or config['expires_at']<=time.time():
        raise ValueError('Session must have a future expiry')
    if exe.endswith(MAGIC):
        old=struct.unpack('<I',exe[-16:-12])[0]
        if old>16384 or old+16>len(exe):
            raise ValueError('Invalid existing session trailer')
        exe=exe[:-old-16]
    data=json.dumps(config,separators=(',',':'),ensure_ascii=True).encode()
    if len(data)>16384:
        raise ValueError('Session configuration too large')
    return exe+data+struct.pack('<I',len(data))+MAGIC
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe',required=True,type=Path)
    parser.add_argument('--session',required=True,type=Path,help='Private backend-generated JSON file')
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    if args.exe.resolve()==args.output.resolve():
        parser.error('Output must differ from the base executable')
    args.output.write_bytes(pack(args.exe.read_bytes(),json.loads(args.session.read_text())))
    print('Session executable created. Keep its upload token private.')
