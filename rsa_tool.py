#!/usr/bin/env python3
"""rsa_tool.py - RSA key generation, encryption and decryption (RFC 8017).

Clean-room, educational. Uses RSAES-OAEP (SHA-256, MGF1-SHA-256), CRT decryption
and Base64 text output via b64dec.py. Python standard library only.

Usage:
  python3 rsa_tool.py keygen  [--bits 2048] pub.json priv.json
  python3 rsa_tool.py encrypt pub.json  input  output [--raw]
  python3 rsa_tool.py decrypt priv.json input  output [--raw]

Input files may be any binary (executables, images, archives). Encrypt writes
Base64 text by default, or raw binary ciphertext with --raw. Decrypt auto-detects
Base64 text vs raw binary ciphertext; --raw forces raw.

NOT audited. For real-world secrets use a vetted library (e.g. OpenSSL, libsodium).
"""
import hashlib
import json
import secrets
import sys

from b64dec import decode as b64_decode

STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
HLEN = 32  # SHA-256


# ---------- Base64 encoder (counterpart of b64dec.decode) ----------
def b64_encode(data, wrap=64):
    out = []
    for i in range(0, len(data), 3):
        chunk = data[i:i + 3]
        n = int.from_bytes(chunk.ljust(3, b"\0"), "big")
        chars = [STD[(n >> s) & 63] for s in (18, 12, 6, 0)]
        keep = len(chunk) + 1
        out.append("".join(chars[:keep]) + "=" * (4 - keep))
    s = "".join(out)
    return "\n".join(s[i:i + wrap] for i in range(0, len(s), wrap)) + "\n"


# ---------- Number theory ----------
def is_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_prime(c):
            return c


def keygen(bits=2048, e=65537):
    if bits < 1024 or bits % 2:
        raise ValueError("bits must be even and >= 1024")
    while True:
        p, q = gen_prime(bits // 2), gen_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        lam = (p - 1) * (q - 1) // _gcd(p - 1, q - 1)
        if n.bit_length() != bits or _gcd(e, lam) != 1:
            continue
        d = pow(e, -1, lam)
        pub = {"n": hex(n), "e": hex(e)}
        priv = {"n": hex(n), "e": hex(e), "d": hex(d), "p": hex(p), "q": hex(q),
                "dp": hex(d % (p - 1)), "dq": hex(d % (q - 1)), "qinv": hex(pow(q, -1, p))}
        return pub, priv


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a


# ---------- OAEP ----------
def mgf1(seed, length):
    out = b""
    for c in range((length + HLEN - 1) // HLEN):
        out += hashlib.sha256(seed + c.to_bytes(4, "big")).digest()
    return out[:length]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_encode(msg, k, label=b""):
    if len(msg) > k - 2 * HLEN - 2:
        raise ValueError("message too long")
    lhash = hashlib.sha256(label).digest()
    db = lhash + b"\0" * (k - len(msg) - 2 * HLEN - 2) + b"\x01" + msg
    seed = secrets.token_bytes(HLEN)
    masked_db = xor(db, mgf1(seed, k - HLEN - 1))
    masked_seed = xor(seed, mgf1(masked_db, HLEN))
    return b"\0" + masked_seed + masked_db


def oaep_decode(em, k, label=b""):
    lhash = hashlib.sha256(label).digest()
    if len(em) != k or k < 2 * HLEN + 2:
        raise ValueError("decryption error")
    y, masked_seed, masked_db = em[0], em[1:1 + HLEN], em[1 + HLEN:]
    seed = xor(masked_seed, mgf1(masked_db, HLEN))
    db = xor(masked_db, mgf1(seed, k - HLEN - 1))
    rest = db[HLEN:]
    i = rest.find(b"\x01")
    ok = y == 0 and db[:HLEN] == lhash and i >= 0 and rest[:i].count(0) == i
    if not ok:  # single generic error, no detail leaked
        raise ValueError("decryption error")
    return rest[i + 1:]


# ---------- RSA ----------
def _load(path):
    with open(path) as f:
        return {k: int(v, 16) for k, v in json.load(f).items()}


def _klen(n):
    return (n.bit_length() + 7) // 8


def encrypt(pub, data):
    n, e = pub["n"], pub["e"]
    k = _klen(n)
    step = k - 2 * HLEN - 2
    blocks = [data[i:i + step] for i in range(0, len(data), step)] or [b""]
    out = b""
    for b in blocks:
        m = int.from_bytes(oaep_encode(b, k), "big")
        out += pow(m, e, n).to_bytes(k, "big")
    return out


def decrypt(priv, data):
    n = priv["n"]
    k = _klen(n)
    if len(data) % k:
        raise ValueError("ciphertext length is not a multiple of the key size")
    out = b""
    for i in range(0, len(data), k):
        c = int.from_bytes(data[i:i + k], "big")
        if c >= n:
            raise ValueError("decryption error")
        m1, m2 = pow(c, priv["dp"], priv["p"]), pow(c, priv["dq"], priv["q"])
        h = (priv["qinv"] * (m1 - m2)) % priv["p"]
        m = m2 + h * priv["q"]
        out += oaep_decode(m.to_bytes(k, "big"), k)
    return out


def read_ciphertext(path, raw=False):
    data = open(path, "rb").read()
    if not raw:
        text = data.decode("latin-1")
        if all(c in STD + "=\r\n\t " for c in text):
            return b64_decode(text, strict=True)
    return data  # raw binary ciphertext


def main(argv):
    a = [x for x in argv[1:]]
    raw = "--raw" in a
    a = [x for x in a if x != "--raw"]
    bits = 2048
    if "--bits" in a:
        i = a.index("--bits")
        bits = int(a[i + 1])
        del a[i:i + 2]
    try:
        if a and a[0] == "keygen" and len(a) == 3:
            pub, priv = keygen(bits)
            json.dump(pub, open(a[1], "w"), indent=1)
            json.dump(priv, open(a[2], "w"), indent=1)
            print("wrote %d-bit keypair (keep %s secret)" % (bits, a[2]))
        elif a and a[0] == "encrypt" and len(a) == 4:
            ct = encrypt(_load(a[1]), open(a[2], "rb").read())
            if raw:
                open(a[3], "wb").write(ct)
            else:
                open(a[3], "w").write(b64_encode(ct))
            print("wrote %d ciphertext bytes (%s)" % (len(ct), "raw" if raw else "Base64"))
        elif a and a[0] == "decrypt" and len(a) == 4:
            pt = decrypt(_load(a[1]), read_ciphertext(a[2], raw))
            open(a[3], "wb").write(pt)
            print("wrote %d bytes" % len(pt))
        else:
            print(__doc__)
            return 1
    except ValueError as e:
        print("error:", e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
