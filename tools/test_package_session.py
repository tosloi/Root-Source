import json
import struct
import time
import unittest
from package_session import pack, MAGIC
class PackTests(unittest.TestCase):
    def setUp(self):
        self.base=b'MZ'+b'fixture'*100
        self.config=dict(version=1,pin='PBS12345',session_id='test_session_123456',api_origin='https://example.invalid',upload_token='test_only_'+'x'*40,expires_at=int(time.time())+3600)
    def test_round_trip(self):
        out=pack(self.base,self.config)
        size=struct.unpack('<I',out[-16:-12])[0]
        self.assertEqual(out[-12:],MAGIC)
        self.assertEqual(json.loads(out[-16-size:-16]),self.config)
        self.assertEqual(out[:-16-size],self.base)
    def test_repack_replaces_old_session(self):
        old=pack(self.base,self.config)
        self.config['pin']='NEW12345'
        self.assertEqual(pack(old,self.config),pack(self.base,self.config))
    def test_insecure_or_credential_urls_rejected(self):
        for url in ['http://example.invalid','https://user:pass@example.invalid','https://example.invalid/path','https://example.invalid?token=x']:
            with self.subTest(url=url),self.assertRaises(ValueError):
                pack(self.base,dict(self.config,api_origin=url))
    def test_expired_rejected(self):
        with self.assertRaises(ValueError): pack(self.base,dict(self.config,expires_at=1))
    def test_header_injection_rejected(self):
        with self.assertRaises(ValueError): pack(self.base,dict(self.config,upload_token='x'*40+'\r\nHeader: value'))
    def test_invalid_executable_rejected(self):
        with self.assertRaises(ValueError): pack(b'not a PE',self.config)
if __name__=='__main__': unittest.main()
