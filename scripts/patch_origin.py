import struct, zlib, io, sys

NEW = "io.github.lime3dsplus.app"
STAGE = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\stage1.zip"

def parse_zip(buf):
    i = buf.rfind(b"PK\x05\x06")
    _,_,_,_,ntot,cdsize,cdoff,_ = struct.unpack("<IHHHHIIH", buf[i:i+22])
    p=cdoff; ents=[]
    for _ in range(ntot):
        (sig,vm,vn,flags,method,mt,md,crc,csize,usize,nlen,elen,cl,ds,ia,ea,lho)=struct.unpack_from("<IHHHHHHIIIHHHHHII", buf, p)
        name=buf[p+46:p+46+nlen].decode("utf-8","replace")
        lh=struct.unpack_from("<IHHHHHIIIHH", buf, lho)
        start=lho+30+lh[9]+lh[10]
        ents.append(dict(name=name,method=method,flags=flags,crc=crc,csize=csize,usize=usize,
                         mtime=mt,mdate=md,payload=buf[start:start+csize]))
        p+=46+nlen+elen+cl
    return ents

def patch_arsc(data):
    d = bytearray(data)
    off = struct.unpack_from("<HHI", d, 0)[1]
    hits=0
    while off+12 <= len(d):
        ctype,chsize,csize = struct.unpack_from("<HHI", d, off)
        if csize==0: break
        if ctype==0x0200:
            nb = NEW.encode("utf-16-le")
            d[off+12:off+12+256] = nb + b"\x00"*(256-len(nb))
            hits+=1
        off+=csize
    return bytes(d), hits

def rebuild(ents):
    out=io.BytesIO(); cent=[]
    for e in ents:
        nb=e["name"].encode(); off=out.tell(); extra=b""
        if e["method"]==0:
            pad=(-(off+30+len(nb)))%4096
            if pad:
                if pad<4: pad+=4096
                extra=struct.pack("<HH",0xD935,pad-4)+b"\x00"*(pad-4)
        out.write(struct.pack("<IHHHHHIIIHH",0x04034b50,20,e["flags"],e["method"],e["mtime"],e["mdate"],
                              e["crc"],len(e["payload"]),e["usize"],len(nb),len(extra)))
        out.write(nb); out.write(extra); out.write(e["payload"])
        cent.append((nb,e,off))
    cd=out.tell()
    for nb,e,off in cent:
        out.write(struct.pack("<IHHHHHHIIIHHHHHII",0x02014b50,20,20,e["flags"],e["method"],e["mtime"],e["mdate"],
                              e["crc"],len(e["payload"]),e["usize"],len(nb),0,0,0,0,0,off))
        out.write(nb)
    cds=out.tell()-cd
    out.write(struct.pack("<IHHHHIIH",0x06054b50,0,0,len(cent),len(cent),cds,cd,0))
    return out.getvalue()

buf=open(STAGE,"rb").read()
ents=parse_zip(buf)
for e in ents:
    if e["name"]=="assets/lspatch/origin.apk":
        raw = zlib.decompress(e["payload"], -15) if e["method"]==8 else e["payload"]
        inner = parse_zip(raw)
        PATCHED_DEX = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\smali\classes-patched.dex"
        import os
        for ie in inner:
            if ie["name"]=="classes.dex" and os.path.exists(PATCHED_DEX):
                nd = open(PATCHED_DEX,"rb").read()
                if ie["method"]==8:
                    co=zlib.compressobj(9, zlib.DEFLATED, -15); ie["payload"]=co.compress(nd)+co.flush()
                else:
                    ie["payload"]=nd
                ie["crc"]=zlib.crc32(nd)&0xffffffff; ie["usize"]=len(nd); ie["method"]=0
                print("classes.dex replaced:", len(nd))
            if ie["name"]=="resources.arsc":
                data = zlib.decompress(ie["payload"], -15) if ie["method"]==8 else ie["payload"]
                data, hits = patch_arsc(data)
                print("origin arsc patched:", hits)
                if ie["method"]==8:
                    co=zlib.compressobj(9, zlib.DEFLATED, -15); ie["payload"]=co.compress(data)+co.flush()
                else:
                    ie["payload"]=data
                ie["crc"]=zlib.crc32(data)&0xffffffff; ie["usize"]=len(data)
        raw2 = rebuild(inner)
        print("origin rebuilt:", len(raw), "->", len(raw2))
        e["payload"]=raw2; e["method"]=0
        e["crc"]=zlib.crc32(raw2)&0xffffffff; e["usize"]=len(raw2)
out=rebuild(ents)
open(STAGE,"wb").write(out)
print("stage1 rewritten:", len(out))
