import struct, hashlib, os, json, time, sys
sys.path.insert(0, r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl")
from apksign_core import gen_rsa, make_cert, pkcs1_sign, rsa_pub_der, der_seq, der_oid, der_null, der_bitstring

STAGE = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\stage1.zip"
OUT   = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\lime3ds-plus-signed.apk"
KEYF  = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\mykey.json"
CERTF = r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\mycert.der"
CHUNK = 1048576

apk = open(STAGE,"rb").read()
i = apk.rfind(b"PK\x05\x06")
eocd = apk[i:i+22]
_, disk, cddisk, nth, ntot, cdsize, cdoff, clen = struct.unpack("<IHHHHIIH", eocd)

def chunk_digests(seg):
    out = []
    for k in range(0, len(seg), CHUNK):
        c = seg[k:k+CHUNK]
        h = hashlib.sha256(); h.update(b"\xa5"); h.update(struct.pack("<I", len(c))); h.update(c)
        out.append(h.digest())
    return out

# sections: [0, cdoff), [cdoff, cdoff+cdsize), eocd(patched to cdoff)
contents = apk[:cdoff]
cd = apk[cdoff:cdoff+cdsize]
eocd_d = bytearray(eocd)
struct.pack_into("<I", eocd_d, 16, cdoff)
segs = [contents, cd, bytes(eocd_d)]
allchunks = []
for s in segs:
    allchunks.extend(chunk_digests(s))
top = hashlib.sha256(b"\x5a" + struct.pack("<I", len(allchunks)) + b"".join(allchunks)).digest()
print("chunks:", len(allchunks), "top:", top.hex()[:24])

if os.path.exists(KEYF):
    key = {k:int(v) for k,v in json.load(open(KEYF)).items()}
    cert = open(CERTF,"rb").read()
else:
    key = gen_rsa(2048); json.dump({k:str(v) for k,v in key.items()}, open(KEYF,"w"))
    cert = make_cert(key); open(CERTF,"wb").write(cert)

def lp(b): return struct.pack("<I", len(b)) + b
ALGO = 0x0103
digests = lp(struct.pack("<I", ALGO) + lp(top))
certs = lp(cert)
attrs = lp(b"")
signed_data = lp(digests) + lp(certs) + attrs
sig = pkcs1_sign(key, signed_data)
signatures = lp(struct.pack("<I", ALGO) + lp(sig))
spki = der_seq(der_seq(der_oid("1.2.840.113549.1.1.1"), der_null()), der_bitstring(rsa_pub_der(key)))
signer = lp(signed_data) + lp(signatures) + lp(spki)
signers = lp(signer)
v2_value = lp(signers)
pair = struct.pack("<I", 0x7109871a) + v2_value
pairs = struct.pack("<Q", len(pair)) + pair
block_size = len(pairs) + 8 + 16
block = struct.pack("<Q", block_size) + pairs + struct.pack("<Q", block_size) + b"APK Sig Block 42"

eocd_new = bytearray(eocd)
struct.pack_into("<I", eocd_new, 16, cdoff + len(block))
out = contents + block + cd + bytes(eocd_new)
open(OUT,"wb").write(out)
print("block:", len(block), "apk:", len(out))
