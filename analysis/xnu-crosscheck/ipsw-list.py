#!/usr/bin/env python3
import sys
from remotezip import RemoteZip
url = sys.argv[1]
pat = sys.argv[2] if len(sys.argv) > 2 else ''
with RemoteZip(url) as z:
    for i in z.infolist():
        if pat in i.filename:
            print(i.file_size, i.compress_size, i.filename)
