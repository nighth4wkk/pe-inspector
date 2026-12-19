"""Verify the sandbox behavior, rather than just checking its configuration."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from backend.app import ROOT


class RunnerTests(unittest.TestCase):
    def test_denies_network_fork_and_limits_memory(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)
            binary=path/'probe'
            binary.write_text('''#!/usr/bin/python3
import errno, json, os, resource, socket
proof={}
try:
    socket.socket()
    proof['network_denied']=False
except OSError as error:
    proof['network_denied']=error.errno==errno.EPERM
try:
    pid=os.fork()
    if pid==0: os._exit(1)
    os.waitpid(pid,0)
    proof['fork_denied']=False
except OSError as error:
    proof['fork_denied']=error.errno==errno.EPERM
try:
    block=bytearray(300*1024**2)
    proof['memory_limited']=False
except MemoryError:
    proof['memory_limited']=True
proof['core_disabled']=resource.getrlimit(resource.RLIMIT_CORE)==(0,0)
open('proof.json','w').write(json.dumps(proof))
''')
            binary.chmod(0o755)
            subprocess.run([sys.executable,'-I',str(ROOT/'backend/runner.py'),str(binary),'sample.exe'],
                           cwd=path,check=True,timeout=10)
            self.assertEqual(json.loads((path/'proof.json').read_text()),
                             dict(network_denied=True,fork_denied=True,memory_limited=True,core_disabled=True))
