import os, sys, hashlib, struct, random, time

# ---------- minimal RSA ----------
def is_probable_prime(n, k=24):
    if n < 2: return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n % p == 0: return n == p
    d = n-1; r = 0
    while d % 2 == 0: d//=2; r+=1
    for _ in range(k):
        a = random.randrange(2, n-1)
        x = pow(a, d, n)
        if x in (1, n-1): continue
        for _ in range(r-1):
            x = pow(x,2,n)
            if x == n-1: break
        else: return False
    return True

def gen_prime(bits):
    while True:
        n = random.getrandbits(bits) | (1 << (bits-1)) | 1
        if is_probable_prime(n): return n

def gen_rsa(bits=2048):
    e = 65537
    while True:
        p = gen_prime(bits//2); q = gen_prime(bits//2)
        if p == q: continue
        phi = (p-1)*(q-1)
        if phi % e == 0: continue
        n = p*q
        if n.bit_length() != bits: continue
        d = pow(e, -1, phi)
        return {"n":n,"e":e,"d":d,"p":p,"q":q}

# ---------- DER helpers ----------
def der_len(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length()+7)//8, "big")
    return bytes([0x80|len(b)]) + b

def der(tag, content): return bytes([tag]) + der_len(len(content)) + content

def der_int(v):
    if v == 0: return der(0x02, b"\x00")
    b = v.to_bytes((v.bit_length()+7)//8, "big")
    if b[0] & 0x80: b = b"\x00"+b
    return der(0x02, b)

def der_seq(*items): return der(0x30, b"".join(items))
def der_set(*items): return der(0x31, b"".join(items))
def der_oid(s):
    parts = [int(x) for x in s.split(".")]
    out = bytes([40*parts[0]+parts[1]])
    for p in parts[2:]:
        if p < 128: out += bytes([p])
        else:
            enc = []; 
            while p: enc.insert(0, p & 0x7f); p >>= 7
            for i in range(len(enc)-1): enc[i] |= 0x80
            out += bytes(enc)
    return der(0x06, out)

def der_bitstring(data, unused=0): return der(0x03, bytes([unused]) + data)
def der_octetstring(b): return der(0x04, b)
def der_utf8(s): return der(0x0c, s.encode())
def der_utctime(dt): return der(0x17, dt)
def der_null(): return b"\x05\x00"

RSA_OID = "1.2.840.113549.1.1.1"
SHA256_RSA_OID = "1.2.840.113549.1.1.11"
CN_OID = "2.5.4.3"
SHA256_OID = "2.16.840.1.101.3.4.2.1"

def rsa_pub_der(key):
    return der_seq(der_int(key["n"]), der_int(key["e"]))

def make_cert(key, cn=b"Lime3DS Plus"):
    # validity
    now = time.gmtime()
    nb = time.strftime("%y%m%d%H%M%SZ", now).encode()
    na = time.strftime("%y%m%d%H%M%SZ", time.gmtime(time.time()+10*365*86400)).encode()
    algo = der_seq(der_oid(SHA256_RSA_OID), der_null())
    name = der_seq(der_set(der_seq(der_oid(CN_OID), der_utf8(cn.decode()))))
    spki = der_seq(der_seq(der_oid(RSA_OID), der_null()), der_bitstring(rsa_pub_der(key)))
    tbs = der_seq(
        der(0xa0, der_int(2)),
        der_int(random.getrandbits(64)),
        algo, name,
        der_seq(der_utctime(nb), der_utctime(na)),
        name, spki,
    )
    sig = pow(int.from_bytes(hashlib.sha256(tbs).digest(), "big"), key["d"], key["n"])
    sig_bytes = sig.to_bytes((key["n"].bit_length()+7)//8, "big")
    cert = der_seq(tbs, algo, der_bitstring(sig_bytes))
    return cert

def pkcs1_sign(key, data):
    h = hashlib.sha256(data).digest()
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + h
    k = (key["n"].bit_length()+7)//8
    ps = b"\xff" * (k - len(digest_info) - 3)
    em = b"\x00\x01" + ps + b"\x00" + digest_info
    return pow(int.from_bytes(em,"big"), key["d"], key["n"]).to_bytes(k, "big")

if __name__ == "__main__":
    t=time.time()
    key = gen_rsa(2048)
    print("keygen seconds:", round(time.time()-t,2))
    cert = make_cert(key)
    print("cert bytes:", len(cert))
    sig = pkcs1_sign(key, b"hello")
    print("sig bytes:", len(sig))
    open(r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\test_key.bin","wb").write(
        str({"n":key["n"],"e":key["e"],"d":key["d"],"p":key["p"],"q":key["q"]}).encode())
    open(r"C:\Users\Steve-Duo\Documents\deepseek-harness\test\dl\test_cert.der","wb").write(cert)
    print("OK")
