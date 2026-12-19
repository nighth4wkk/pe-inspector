#!/usr/bin/env python3
"""Generate a PE structure fixture for parser testing; do not run the generated EXE."""
import argparse
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.fixtures import pe

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('output',type=Path)
parser.add_argument('--bits',type=int,choices=[32,64],default=64)
args=parser.parse_args()
args.output.write_bytes(pe(args.bits,imports=True,exports=True))
print(f'Created {args.output} (test fixture, PE{args.bits})')
