#!/usr/bin/env python3
"""Small deterministic mutation smoke test. Not a substitute for sustained fuzzing."""
import argparse
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tests.fixtures import pe

argparser=argparse.ArgumentParser(description=__doc__)
argparser.add_argument('--parser',required=True,type=Path,help='ASan/UBSan-instrumented C parser')
args=argparser.parse_args()
binary=args.parser.resolve()
rng=random.Random(42)
bases=[pe(),pe(64,imports=True,exports=True),pe(imports=True,empty_dll=True),pe(no_sections=True)]
samples=list(bases)
for i in range(160):
    data=bytearray(bases[i%len(bases)])
    for _ in range(rng.randrange(1,9)):
        data[rng.randrange(len(data))]=rng.randrange(256)
    if i%8==0: data=data[:rng.randrange(1,len(data))]
    samples.append(bytes(data))
with tempfile.TemporaryDirectory(prefix='pe-sanitizers-') as directory:
    path=Path(directory)
    for index,data in enumerate(samples):
        (path/'sample.exe').write_bytes(data)
        result=subprocess.run([str(binary),'sample.exe','-json'],cwd=path,
            stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
            env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'},timeout=2)
        log=result.stderr.decode(errors='replace')
        if any(marker in log for marker in ('ERROR: AddressSanitizer','runtime error:','AddressSanitizer:DEADLYSIGNAL')):
            raise SystemExit(f'Sanitizer failure at input {index}:\n{log[:4000]}')
        if result.returncode not in (0,1,2):
            raise SystemExit(f'Unexpected exit at input {index}: {result.returncode}\n{log[:4000]}')
print(f'{len(samples)} inputs; no ASan/UBSan findings (leak checking disabled).')
