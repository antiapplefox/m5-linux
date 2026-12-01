#!/usr/bin/env python3
"""Parse an Apple kernelcache (MH_FILESET) and its com.apple.kernel entry."""
import struct, sys
LC_SEGMENT_64=0x19; LC_SYMTAB=0x2; LC_FILESET_ENTRY=0x80000035; LC_FUNCTION_STARTS=0x26
def load(path):
    return open(path,'rb').read()
def parse_header(buf, off):
    magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, res = struct.unpack_from('<IiiIIIII', buf, off)
    assert magic == 0xfeedfacf, hex(magic)
    p = off + 32
    cmds = []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', buf, p)
        cmds.append((cmd, p, size))
        p += size
    return ftype, cmds
def segments(buf, cmds):
    segs = []
    for cmd, p, size in cmds:
        if cmd == LC_SEGMENT_64:
            name = buf[p+8:p+24].rstrip(b'\0').decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', buf, p+24)
            nsects = struct.unpack_from('<I', buf, p+64)[0]
            sects = []
            q = p + 72
            for i in range(nsects):
                sname = buf[q:q+16].rstrip(b'\0').decode(); segname = buf[q+16:q+32].rstrip(b'\0').decode()
                addr, sz = struct.unpack_from('<QQ', buf, q+32); foff = struct.unpack_from('<I', buf, q+48)[0]
                sects.append((segname, sname, addr, sz, foff))
                q += 80
            segs.append((name, vmaddr, vmsize, fileoff, filesize, sects))
    return segs
def fileset_entries(buf, cmds):
    out = []
    for cmd, p, size in cmds:
        if cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, stroff = struct.unpack_from('<QQI', buf, p+8)
            name = buf[p+stroff:p+size].split(b'\0')[0].decode()
            out.append((name, vmaddr, fileoff))
    return out
def symtab(buf, cmds, base=0):
    for cmd, p, size in cmds:
        if cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', buf, p+8)
            syms = {}
            for i in range(nsyms):
                n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from('<IBBHQ', buf, base+symoff+16*i)
                name = buf[base+stroff+n_strx:].split(b'\0',1)[0].decode(errors='replace')
                if n_value: syms[name] = n_value
            return syms
    return {}
def function_starts(buf, cmds, text_vmaddr):
    for cmd, p, size in cmds:
        if cmd == LC_FUNCTION_STARTS:
            dataoff, datasize = struct.unpack_from('<II', buf, p+8)
            out = []; addr = text_vmaddr; i = dataoff; end = dataoff+datasize
            while i < end:
                v = 0; shift = 0
                while True:
                    b = buf[i]; i += 1
                    v |= (b & 0x7f) << shift; shift += 7
                    if not b & 0x80: break
                if v == 0: break
                addr += v; out.append(addr)
            return out
    return []

class Image:
    def __init__(self, path, kernel_off=32768):
        self.buf = load(path)
        self.ft, self.cmds = parse_header(self.buf, kernel_off)
        self.segs = segments(self.buf, self.cmds)
        self.syms = symtab(self.buf, self.cmds, 0)
        self.addr2sym = {v:k for k,v in self.syms.items()}
    def va2off(self, va):
        for name, vmaddr, vmsize, fileoff, filesize, sects in self.segs:
            if vmaddr <= va < vmaddr + filesize:
                return fileoff + (va - vmaddr)
        return None
    def read(self, va, n):
        o = self.va2off(va)
        return self.buf[o:o+n] if o is not None else None
    def sect(self, segname, sname):
        for s in self.segs:
            for sec in s[5]:
                if sec[0]==segname and sec[1]==sname: return sec
    def cstr(self, va, maxlen=300):
        b = self.read(va, maxlen)
        if b is None: return None
        return b.split(b'\0',1)[0].decode(errors='replace')
