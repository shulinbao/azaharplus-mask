import struct, zlib, io, sys
sys.path.insert(0, r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl")
from axml2 import AXML

SRC = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\lime3ds-base.apk"
OUTSTAGE = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\stage1.zip"
OLD = "io.github.lime3ds.android"
NEW = "io.github.lime3dsplus.app"   # same length as OLD (25)
LABEL = "Lime3DS Plus"
assert len(OLD) == len(NEW) == 25



def patch_arsc_pkgname(arsc, new_name):
    d = bytearray(arsc)
    htype, hsize, size = struct.unpack_from("<HHI", d, 0)
    off = hsize
    hits = 0
    while off + 12 <= len(d):
        ctype, chsize, csize = struct.unpack_from("<HHI", d, off)
        if csize == 0: break
        if ctype == 0x0200:
            nm = bytes(d[off+12:off+12+256]).decode("utf-16-le").split("\x00")[0]
            nb = new_name.encode("utf-16-le")
            field = nb + b"\x00" * (256 - len(nb))
            d[off+12:off+12+256] = field
            hits += 1
        off += csize
    return bytes(d), hits

def patch_sparse_switch(dex, old_key, new_key):
    """Replace int32 key in the (int32 key, int32 target) lookup table, keep sorted."""
    d = bytearray(dex)
    hits = 0
    n = len(d)
    for i in range(0, n-8, 2):
        if d[i] == 0x00 and d[i+1] == 0x02:
            size = d[i+2] | (d[i+3] << 8)
            if size < 2 or size > 2000: continue
            ko = i + 4
            to = ko + size*4
            if to + size*4 > n: continue
            keys = [struct.unpack_from("<i", d, ko+4*k)[0] for k in range(size)]
            tgs  = [struct.unpack_from("<i", d, to+4*k)[0] for k in range(size)]
            if old_key not in keys: continue
            idx = keys.index(old_key)
            keys[idx] = new_key
            pairs = sorted(zip(keys, tgs))
            for k,(kk,tt) in enumerate(pairs):
                struct.pack_into("<i", d, ko+4*k, kk)
                struct.pack_into("<i", d, to+4*k, tt)
            hits += 1
    return bytes(d), hits

buf = open(SRC,"rb").read()
i = buf.rfind(b"PK\x05\x06")
_,_,_,_,ntot,cdsize,cdoff,_ = struct.unpack("<IHHHHIIH", buf[i:i+22])
entries=[]; p=cdoff
for _ in range(ntot):
    (sig,vm,vn,flags,method,mt,md,crc,csize,usize,nlen,elen,cl,ds,ia,ea,lho)=struct.unpack_from("<IHHHHHHIIIHHHHHII", buf, p)
    name=buf[p+46:p+46+nlen].decode("utf-8","replace")
    entries.append(dict(name=name,method=method,flags=flags,crc=crc,csize=csize,usize=usize,lho=lho,mt=mt,md=md))
    p+=46+nlen+elen+cl

def payload(e):
    lho=e["lho"]
    (s,v,f,m,mt,md,crc,cs,us,nl,el)=struct.unpack_from("<IHHHHHIIIHH", buf, lho)
    return buf[lho+30+nl+el: lho+30+nl+el+cs]

# ---- patch module apk ----
MOD = "assets/lspatch/modules/com.eagle.emulator.apk"
mod_e = [e for e in entries if e["name"]==MOD][0]
mod = payload(mod_e)
if mod_e["method"] == 8:
    mod = zlib.decompress(mod, -15)
mz = zipfile_entries = []
mi = mod.rfind(b"PK\x05\x06")
_,_,_,_,mntot,mcdsize,mcdoff,_ = struct.unpack("<IHHHHIIH", mod[mi:mi+22])
mp = mcdoff; ml=[]
for _ in range(mntot):
    (sig,vm,vn,flags,method,mt,md,crc,csize,usize,nlen,elen,cl,ds,ia,ea,lho)=struct.unpack_from("<IHHHHHHIIIHHHHHII", mod, mp)
    name=mod[mp+46:mp+46+nlen].decode("utf-8","replace")
    ml.append(dict(name=name,method=method,flags=flags,crc=crc,csize=csize,usize=usize,lho=lho,mt=mt,md=md))
    mp+=46+nlen+elen+cl
def mpayout(e):
    lho=e["lho"]
    (s,v,f,m,mt,md,crc,cs,us,nl,el)=struct.unpack_from("<IHHHHHIIIHH", mod, lho)
    return mod[lho+30+nl+el: lho+30+nl+el+cs]

outb=io.BytesIO(); mcent=[]
hits=0
for e in ml:
    raw = mpayout(e)
    dec = zlib.decompress(raw, -15) if e["method"]==8 else raw
    n1 = dec.count(OLD.encode("utf-8"))
    n2 = dec.count(OLD.encode("utf-16-le"))
    if n1 or n2:
        hits += n1 + n2
        dec = dec.replace(OLD.encode("utf-8"), NEW.encode("utf-8"))
        dec = dec.replace(OLD.encode("utf-16-le"), NEW.encode("utf-16-le"))
        if e["name"].endswith(".dex"):
            dec, sw = patch_sparse_switch(dec, 703291211, 1149480087)
            hits += sw
        if e["name"].endswith(".dex") and dec[:4] == b"dex\n":
            import hashlib
            db = bytearray(dec)
            db[12:32] = hashlib.sha1(bytes(db[32:])).digest()
            db[8:12] = struct.pack("<I", zlib.adler32(bytes(db[12:])) & 0xffffffff)
            dec = bytes(db)
        if e["method"]==8:
            co=zlib.compressobj(9, zlib.DEFLATED, -15); data=co.compress(dec)+co.flush()
        else:
            data=dec
        crc=zlib.crc32(dec)&0xffffffff; usize=len(dec); method=e["method"]
    else:
        data=raw; crc=e["crc"]; usize=e["usize"]; method=e["method"]
    nb=e["name"].encode()
    off=outb.tell()
    extra=b""
    if method==0:
        pad=(-(off+30+len(nb)))%4
        if pad:
            if pad<4: pad+=4
            extra=struct.pack("<HH",0xD935,pad-4)+b"\x00"*(pad-4)
    outb.write(struct.pack("<IHHHHHIIIHH",0x04034b50,20,e["flags"],method,e["mt"],e["md"],crc,len(data),usize,len(nb),len(extra)))
    outb.write(nb); outb.write(extra); outb.write(data)
    mcent.append((nb,method,crc,len(data),usize,off,e))
mcd=outb.tell()
for nb,method,crc,cs,us,off,e in mcent:
    outb.write(struct.pack("<IHHHHHHIIIHHHHHII",0x02014b50,20,20,e["flags"],method,e["mt"],e["md"],crc,cs,us,len(nb),0,0,0,0,0,off))
    outb.write(nb)
mcdsize=outb.tell()-mcd
outb.write(struct.pack("<IHHHHIIH",0x06054b50,0,0,len(mcent),len(mcent),mcdsize,mcd,0))
newmod=outb.getvalue()
print("module patched: %d occurrences of old package, new size %d (was %d)" % (hits, len(newmod), len(mod)))

# ---- manifest ----
mn = [e for e in entries if e["name"]=="AndroidManifest.xml"][0]
raw = zlib.decompress(payload(mn), -15)
ax = AXML(raw)
strings=[s.replace(OLD,NEW) for s in ax.strings]
li=len(strings); strings.append(LABEL)
d=bytearray(ax.data); off=ax.rest_off; end=len(d); patched=0
while off+8<=end:
    ctype,hsize,csize=struct.unpack_from("<HHI",d,off)
    if csize==0 or off+csize>end: break
    if ctype==0x0102:
        ns,name=struct.unpack_from("<II",d,off+16)
        nm=ax.strings[name] if name<len(ax.strings) else ""
        ast,asz,ac=struct.unpack_from("<HHH",d,off+24)
        if nm=="application":
            for k in range(ac):
                a=off+16+ast+k*asz
                ans,aname,araw=struct.unpack_from("<III",d,a)
                anm=ax.strings[aname] if aname<len(ax.strings) else ""
                if anm=="label":
                    tsz,r0,dt,td=struct.unpack_from("<HBBI",d,a+12)
                    struct.pack_into("<I",d,a+8,li)
                    struct.pack_into("<HBBI",d,a+12,tsz,r0,0x03,li)
                    patched+=1
                if anm=="debuggable":
                    tsz,r0,dt,td=struct.unpack_from("<HBBI",d,a+12)
                    struct.pack_into("<I",d,a+8,0x0)
                    struct.pack_into("<HBBI",d,a+12,tsz,r0,0x12,0x0)
                    print("debuggable set to true")
    off+=csize
pool=ax.rebuild_pool(strings); rest=bytes(d[ax.rest_off:])
manifest=struct.pack("<HHI",0x0003,8,8+len(pool)+len(rest))+pool+rest
print("manifest: label patched", patched, "pkg ->", NEW)

# ---- rebuild outer ----
out=io.BytesIO(); cent=[]
for e in entries:
    name=e["name"]; low=name.lower()
    if low.startswith("meta-inf/") and (low.endswith(".sf") or low.endswith(".rsa") or low.endswith(".dsa") or low.endswith(".ec") or low=="meta-inf/manifest.mf"):
        continue
    if name=="AndroidManifest.xml":
        data=manifest; method=8; crc=zlib.crc32(data)&0xffffffff; usize=len(data)
        co=zlib.compressobj(9,zlib.DEFLATED,-15); data_c=co.compress(data)+co.flush()
    elif name=="resources.arsc":
        raw = payload(e)
        arsc = zlib.decompress(raw, -15) if e["method"]==8 else raw
        arsc, ah = patch_arsc_pkgname(arsc, NEW)
        print("resources.arsc package name patched:", ah)
        if e["method"]==8:
            co=zlib.compressobj(9, zlib.DEFLATED, -15); data_c=co.compress(arsc)+co.flush()
        else:
            data_c=arsc
        method=e["method"]; crc=zlib.crc32(arsc)&0xffffffff; usize=len(arsc)
    elif name==MOD:
        data_c=newmod; method=0; crc=zlib.crc32(newmod)&0xffffffff; usize=len(newmod)
    else:
        data_c=payload(e); method=e["method"]; crc=e["crc"]; usize=e["usize"]
    nb=name.encode(); off=out.tell(); extra=b""
    if method==0:
        pad=(-(off+30+len(nb)))%4096
        if pad:
            if pad<4: pad+=4096
            extra=struct.pack("<HH",0xD935,pad-4)+b"\x00"*(pad-4)
    out.write(struct.pack("<IHHHHHIIIHH",0x04034b50,20,e["flags"],method,e["mt"],e["md"],crc,len(data_c),usize,len(nb),len(extra)))
    out.write(nb); out.write(extra); out.write(data_c)
    cent.append((nb,method,crc,len(data_c),usize,off,e))
cd=out.tell()
for nb,method,crc,cs,us,off,e in cent:
    out.write(struct.pack("<IHHHHHHIIIHHHHHII",0x02014b50,20,20,e["flags"],method,e["mt"],e["md"],crc,cs,us,len(nb),0,0,0,0,0,off))
    out.write(nb)
cdsize2=out.tell()-cd
out.write(struct.pack("<IHHHHIIH",0x06054b50,0,0,len(cent),len(cent),cdsize2,cd,0))
open(OUTSTAGE,"wb").write(out.getvalue())
print("stage rebuilt:", len(out.getvalue()))
