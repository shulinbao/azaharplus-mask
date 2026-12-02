import struct

class AXML:
    def __init__(self, data):
        self.data = bytearray(data)
        self._parse()
    def _parse(self):
        d = self.data
        assert struct.unpack_from("<H", d, 0)[0] == 0x0003
        off = 8
        ctype, hsize, csize = struct.unpack_from("<HHI", d, off)
        assert ctype == 0x0001
        self.pool_off, self.pool_hsize, self.pool_size = off, hsize, csize
        str_count, style_count, flags, strings_start, styles_start = struct.unpack_from("<IIIII", d, off+8)
        self.flags = flags
        self.utf8 = bool(flags & 0x100)
        self.offsets = list(struct.unpack_from("<%dI" % str_count, d, off+hsize))
        base = off + strings_start
        self.strings = []
        for o in self.offsets:
            p = base + o
            if self.utf8:
                l = d[p]
                if l & 0x80:
                    l = ((l & 0x7f) << 8) | d[p+1]; p += 2
                else: p += 1
                bl = d[p]
                if bl & 0x80:
                    bl = ((bl & 0x7f) << 8) | d[p+1]; p += 2
                else: p += 1
                self.strings.append(bytes(d[p:p+bl]).decode("utf-8", "replace"))
            else:
                l = struct.unpack_from("<H", d, p)[0]; p += 2
                if l & 0x8000:
                    l2 = struct.unpack_from("<H", d, p)[0]; p += 2
                    l = ((l & 0x7fff) << 16) | l2
                self.strings.append(bytes(d[p:p+l*2]).decode("utf-16-le", "replace"))
        self.rest_off = off + csize
    def rebuild_pool(self, strings):
        enc = []
        for s in strings:
            if self.utf8:
                b = s.encode("utf-8")
                cl = len(s)
                def L(n):
                    if n < 0x80: return bytes([n])
                    return bytes([0x80 | (n>>8), n & 0xff])
                enc.append(L(cl) + L(len(b)) + b + b"\x00")
            else:
                b = s.encode("utf-16-le"); n = len(b)//2
                def L16(x):
                    if x < 0x8000: return struct.pack("<H", x)
                    return struct.pack("<H", 0x8000 | (x>>16)) + struct.pack("<H", x & 0xffff)
                enc.append(L16(n) + b + b"\x00\x00")
        blob = b"".join(enc) + b"\x00" * ((-sum(len(e) for e in enc)) % 4)
        n = len(strings)
        hsize = 28
        strings_start = hsize + 4*n
        chunk_size = strings_start + len(blob)
        offs = b"".join(struct.pack("<I", sum(len(e) for e in enc[:i])) for i in range(n))
        return struct.pack("<HHI", 0x0001, hsize, chunk_size) + struct.pack("<IIIII", n, 0, self.flags, strings_start, 0) + offs + blob

if __name__ == "__main__":
    import zipfile
    apk = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\lime3ds-base.apk"
    z = zipfile.ZipFile(apk)
    ax = AXML(z.read("AndroidManifest.xml"))
    print("utf8:", ax.utf8, "count:", len(ax.strings))
    print(ax.strings[:14])
    pk = [s for s in ax.strings if s.startswith("io.github") or s.startswith("org.") or s.startswith("com.")]
    print("pkg-like:", pk)
    labs = [((i,s)) for i,s in enumerate(ax.strings) if s in ("label","package","name")]
    print("key strings:", labs)
