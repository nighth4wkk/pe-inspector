import concurrent.futures
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote
from backend import app
from tests.fixtures import pe


def request(body=b'', path='/api/analyze', method='POST', **changes):
    env={'REQUEST_METHOD':method,'PATH_INFO':path,'CONTENT_LENGTH':str(len(body)),
         'CONTENT_TYPE':'application/octet-stream','HTTP_X_FILENAME':quote('пример.exe'),
         'wsgi.input':io.BytesIO(body)}
    env.update(changes); result={}
    def start(status,headers): result.update(status=int(status.split()[0]),headers=dict(headers))
    raw=b''.join(app.application(env,start))
    result['body']=json.loads(raw) if result['headers']['Content-Type'].startswith('application/json') else raw
    return result


class APITests(unittest.TestCase):
    def test_pe32_no_imports_valid_json_and_hashes(self):
        data=pe(); r=request(data); self.assertEqual(r['status'],200,r); d=r['body']['data']
        self.assertNotIn('warnings', r['body'])
        self.assertEqual(d['file']['path'],'пример.exe'); self.assertEqual(d['file']['type'],'PE32')
        self.assertEqual(d['hashes']['sha256'],hashlib.sha256(data).hexdigest())
        self.assertEqual(d['hashes']['md5'],hashlib.md5(data).hexdigest())
        self.assertEqual(d['imports'],[]); self.assertEqual(d['exports'],{'count':0,'functions':[]})
        self.assertEqual(d['headers']['entry_point_rva'],'0x1000')

    def test_pe64_imports_and_ordinal(self):
        r=request(pe(64,imports=True)); self.assertEqual(r['status'],200,r); d=r['body']['data']
        self.assertEqual(d['file']['machine'],'AMD64'); self.assertEqual(d['headers']['image_base'],'0x140000000')
        self.assertEqual(d['imports'][0]['functions'],[{'name':'ExitProcess'},{'name':'#66'}])
        self.assertEqual(d['imports'][1]['name'],'USER32.dll')

    def test_exports_without_imports_and_correct_eat_rva(self):
        r=request(pe(exports=True)); self.assertEqual(r['status'],200,r)
        self.assertEqual(r['body']['data']['exports']['functions'],[{'name':'ExampleExport','rva':'0x1000'}])

    def test_empty_dll_does_not_break_json(self):
        r=request(pe(imports=True,empty_dll=True)); self.assertEqual(r['status'],200,r)
        self.assertEqual(r['body']['data']['imports'][0]['functions'],[])
        self.assertEqual(len(r['body']['data']['imports']),2)

    def test_zero_sections_valid_json(self):
        r=request(pe(no_sections=True)); self.assertEqual(r['status'],200,r)
        self.assertEqual(r['body']['data']['sections'],[])

    def test_non_utf8_name_is_valid_json(self):
        data=bytearray(pe()); data[0x178]=0xff; r=request(bytes(data))
        self.assertEqual(r['status'],200,r)
        self.assertTrue(r['body']['data']['sections'][0]['name'].startswith('\u00ff'))

    def test_bad_inputs(self):
        for data in (b'MZ',b'not PE',bytes(400)):
            with self.subTest(data=data[:10]): self.assertEqual(request(data)['status'],422)
        data=bytearray(pe()); struct.pack_into('<I',data,60,0xfffffffe)
        self.assertEqual(request(bytes(data))['status'],422)
        data=bytearray(pe()); struct.pack_into('<H',data,0x86,97)
        self.assertEqual(request(bytes(data))['body']['error']['code'],'parser_limit')
        data=bytearray(pe()); struct.pack_into('<I',data,0x178+16,0xffffffff)
        self.assertEqual(request(bytes(data))['status'],422)

    def test_native_bounds_reject_bad_import(self):
        data=bytearray(pe(imports=True)); struct.pack_into('<I',data,0x400+12,0xdeadbeef)
        r=request(bytes(data)); self.assertEqual(r['status'],422,r)
        self.assertEqual(r['body']['error']['code'],'parser_rejected')

    def test_limits_content_type_and_length(self):
        for body,changes,status in [(b'x',{'CONTENT_LENGTH':str(app.MAX_UPLOAD+1)},413),
            (b'',{},400),(b'x',{'CONTENT_LENGTH':''},411),(b'x',{'CONTENT_TYPE':'text/plain'},415),
            (b'x',{'HTTP_X_FILENAME':'evil.txt'},400),(b'x',{'HTTP_TRANSFER_ENCODING':'chunked'},400)]:
            with self.subTest(changes=changes): self.assertEqual(request(body,**changes)['status'],status)
        self.assertEqual(request(b'x',CONTENT_LENGTH='100')['body']['error']['code'],'incomplete_upload')

    def test_filename_traversal_is_reduced_to_basename(self):
        r=request(pe(),HTTP_X_FILENAME=quote('../../evil.exe'))
        self.assertEqual(r['body']['meta']['filename'],'evil.exe')
        self.assertEqual(r['body']['data']['file']['path'],'evil.exe')

    def test_slots_busy(self):
        app.SLOTS.acquire(); app.SLOTS.acquire()
        try: self.assertEqual(request(pe())['body']['error']['code'],'busy')
        finally: app.SLOTS.release(); app.SLOTS.release()

    def test_parallel_requests_are_isolated(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            rs=list(pool.map(request,[pe(),pe(64,imports=True)]))
        self.assertEqual([r['status'] for r in rs],[200,200])
        self.assertEqual([r['body']['data']['file']['type'] for r in rs],['PE32','PE32+'])

    def test_cleanup_success_and_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch('tempfile.tempdir',directory):
                self.assertEqual(request(pe())['status'],200); self.assertEqual(request(b'MZ')['status'],422)
            self.assertEqual(list(Path(directory).iterdir()),[])

    def test_missing_binary(self):
        with patch.object(app,'PARSER',Path('/missing/parser')):
            self.assertEqual(request(pe())['status'],503)
            self.assertEqual(request(path='/api/health',method='GET')['status'],503)

    def test_timeout_kills_process(self):
        with tempfile.TemporaryDirectory() as directory:
            binary=Path(directory)/'parser'; binary.write_text('#!/usr/bin/python3\nwhile True: pass\n'); binary.chmod(0o755)
            with patch.object(app,'PARSER',binary), patch.object(app,'PARSER_TIMEOUT',0.15):
                self.assertEqual(request(pe())['body']['error']['code'],'parser_timeout')

    def test_bad_native_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            binary=Path(directory)/'parser'
            binary.write_text('#!/usr/bin/python3\nopen("output.json","w").write("{invalid}")\n'); binary.chmod(0o755)
            with patch.object(app,'PARSER',binary):
                self.assertEqual(request(pe())['body']['error']['code'],'invalid_parser_output')

    def test_static_health_routes_headers(self):
        r=request(path='/api/health',method='GET'); self.assertEqual(r['status'],200)
        self.assertEqual(r['headers']['Cache-Control'],'no-store')
        self.assertIn("object-src 'none'",r['headers']['Content-Security-Policy'])
        self.assertEqual(request(path='/api/analyze',method='GET')['status'],405)
        self.assertEqual(request(path='/../backend/app.py',method='GET')['status'],404)
        r=request(path='/',method='GET'); self.assertEqual(r['status'],200)
        self.assertIn(b'PE Inspector',r['body'])


if __name__=='__main__': unittest.main()
