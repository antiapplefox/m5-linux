#!/usr/bin/env python3
import sys, os, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kcparse import *
from capstone import *
im = Image(sys.argv[1]); md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata = True
f = int(sys.argv[2], 16); offs = [int(x, 16) for x in sys.argv[3].split(',')]
ctx = int(sys.argv[4]) if len(sys.argv) > 4 else 6
ins = list(md.disasm(im.read(f, int(os.environ.get("WIN","0x3000"),16)), f))
for n, i in enumerate(ins):
    m = re.search(r'#(0x[0-9a-f]+|\d+)\]', i.op_str)
    if m and i.mnemonic.startswith('ld') and int(m.group(1), 0) in offs:
        for j in ins[max(0, n - ctx):n + ctx]:
            print('  ', hex(j.address)[-7:], j.mnemonic, j.op_str, '<<' if j is i else '')
        print('  --')
