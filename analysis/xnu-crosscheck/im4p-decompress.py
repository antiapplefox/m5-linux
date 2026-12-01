#!/usr/bin/env python3
import sys
from pyimg4 import IM4P
src, dst = sys.argv[1], sys.argv[2]
im = IM4P(open(src,'rb').read())
print("fourcc", im.fourcc, "desc", im.description, "enc", im.payload.encrypted, "comp", im.payload.compression)
im.payload.decompress()
open(dst,'wb').write(im.payload.output().data)
print("wrote", dst, len(im.payload.output().data))
