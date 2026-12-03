#!/usr/bin/env python3
import sys, os
from remotezip import RemoteZip
url, outdir = sys.argv[1], sys.argv[2]
with RemoteZip(url) as z:
    for name in sys.argv[3:]:
        z.extract(name, outdir)
        print("got", name)
