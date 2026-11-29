"""Pure-Python primitives for the independent reference decoder. Test use only: slow, not constant-time.

Implemented from the RFCs, sharing no code with the Rust implementation:
- ChaCha20, Poly1305, AEAD_CHACHA20_POLY1305 (RFC 8439)
- HChaCha20 / XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha)
- Argon2id v1.3 (RFC 9106)
- HKDF-SHA256 (RFC 5869)
"""

import hashlib
import hmac
import struct

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF

# ---------------------------------------------------------------- ChaCha20


def _rotl32(v, n):
    return ((v << n) & M32) | (v >> (32 - n))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = _rotl32(s[b] ^ s[c], 7)


def _rounds(s):
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12); _quarter(s, 1, 5, 9, 13); _quarter(s, 2, 6, 10, 14); _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15); _quarter(s, 1, 6, 11, 12); _quarter(s, 2, 7, 8, 13); _quarter(s, 3, 4, 9, 14)


_SIGMA = struct.unpack("<4I", b"expand 32-byte k")


def chacha20_block(key, counter, nonce):
    init = list(_SIGMA) + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    s = init[:]
    _rounds(s)
    return struct.pack("<16I", *[(a + b) & M32 for a, b in zip(s, init)])


def chacha20_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], ks))
    return bytes(out)


def hchacha20(key, nonce16):
    s = list(_SIGMA) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    _rounds(s)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


# ---------------------------------------------------------------- Poly1305 / AEAD


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b):
    return b"\x00" * (-len(b) % 16)


def _mac_data(aad, ct):
    return aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))


def chacha20poly1305_encrypt(key, nonce12, aad, pt):
    otk = chacha20_block(key, 0, nonce12)[:32]
    ct = chacha20_xor(key, 1, nonce12, pt)
    return ct + poly1305(otk, _mac_data(aad, ct))


def chacha20poly1305_decrypt(key, nonce12, aad, data):
    if len(data) < 16:
        return None
    ct, tag = data[:-16], data[-16:]
    otk = chacha20_block(key, 0, nonce12)[:32]
    if not hmac.compare_digest(poly1305(otk, _mac_data(aad, ct)), tag):
        return None
    return chacha20_xor(key, 1, nonce12, ct)


def _xnonce(key, nonce24):
    return hchacha20(key, nonce24[:16]), b"\x00" * 4 + nonce24[16:]


def xchacha_seal(key, nonce24, aad, pt):
    """Returns nonce || ciphertext || tag."""
    sub, n = _xnonce(key, nonce24)
    return nonce24 + chacha20poly1305_encrypt(sub, n, aad, pt)


def xchacha_open(key, aad, data):
    if len(data) < 24 + 16:
        return None
    sub, n = _xnonce(key, data[:24])
    return chacha20poly1305_decrypt(sub, n, aad, data[24:])


# ---------------------------------------------------------------- HKDF / HMAC


def hkdf_sha256(ikm, salt, info, length=32):
    prk = hmac.new(salt if salt is not None else b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# ---------------------------------------------------------------- Argon2id (RFC 9106)


def _blake2b(data, n):
    return hashlib.blake2b(data, digest_size=n).digest()


def _h_prime(data, t):
    if t <= 64:
        return _blake2b(struct.pack("<I", t) + data, t)
    r = (t + 31) // 32 - 2
    v = _blake2b(struct.pack("<I", t) + data, 64)
    out = v[:32]
    for _ in range(r - 1):
        v = _blake2b(v, 64)
        out += v[:32]
    return out + _blake2b(v, t - 32 * r)


def _rotr64(v, n):
    return (v >> n) | ((v << (64 - n)) & M64)


def _gb(v, a, b, c, d):
    va, vb, vc, vd = v[a], v[b], v[c], v[d]
    va = (va + vb + 2 * (va & M32) * (vb & M32)) & M64; vd = _rotr64(vd ^ va, 32)
    vc = (vc + vd + 2 * (vc & M32) * (vd & M32)) & M64; vb = _rotr64(vb ^ vc, 24)
    va = (va + vb + 2 * (va & M32) * (vb & M32)) & M64; vd = _rotr64(vd ^ va, 16)
    vc = (vc + vd + 2 * (vc & M32) * (vd & M32)) & M64; vb = _rotr64(vb ^ vc, 63)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def _permute(v):
    _gb(v, 0, 4, 8, 12); _gb(v, 1, 5, 9, 13); _gb(v, 2, 6, 10, 14); _gb(v, 3, 7, 11, 15)
    _gb(v, 0, 5, 10, 15); _gb(v, 1, 6, 11, 12); _gb(v, 2, 7, 8, 13); _gb(v, 3, 4, 9, 14)


_ROWS = [list(range(16 * i, 16 * i + 16)) for i in range(8)]
_COLS = [[w for k in range(8) for w in (2 * j + 16 * k, 2 * j + 16 * k + 1)] for j in range(8)]


def _compress(x, y):
    r = [a ^ b for a, b in zip(x, y)]
    q = r[:]
    for idx in _ROWS + _COLS:
        v = [q[i] for i in idx]
        _permute(v)
        for i, w in zip(idx, v):
            q[i] = w
    return [a ^ b for a, b in zip(q, r)]


def _words(b):
    return list(struct.unpack("<128Q", b))


_ZERO = [0] * 128


def argon2id(password, salt, t_cost, m_cost, p, tag_len=32, secret=b"", ad=b""):
    y, version = 2, 0x13
    h0 = _blake2b(
        struct.pack("<6I", p, tag_len, m_cost, t_cost, version, y)
        + struct.pack("<I", len(password)) + password
        + struct.pack("<I", len(salt)) + salt
        + struct.pack("<I", len(secret)) + secret
        + struct.pack("<I", len(ad)) + ad,
        64,
    )
    m = 4 * p * (m_cost // (4 * p))
    q = m // p
    seg = q // 4
    B = [[None] * q for _ in range(p)]
    for lane in range(p):
        for j in (0, 1):
            B[lane][j] = _words(_h_prime(h0 + struct.pack("<II", j, lane), 1024))

    for r in range(t_cost):
        for sl in range(4):
            for lane in range(p):
                independent = r == 0 and sl < 2
                start = 2 if (r == 0 and sl == 0) else 0
                addresses, counter = None, 0

                def next_addresses():
                    nonlocal addresses, counter
                    counter += 1
                    z = [r, lane, sl, m, t_cost, y, counter] + [0] * 121
                    addresses = _compress(_ZERO, _compress(_ZERO, z))

                if independent and start == 2:
                    next_addresses()
                for i in range(start, seg):
                    cur = sl * seg + i
                    prev = cur - 1 if cur > 0 else q - 1
                    if independent:
                        if i % 128 == 0:
                            next_addresses()
                        rand = addresses[i % 128]
                    else:
                        rand = B[lane][prev][0]
                    j1, j2 = rand & M32, rand >> 32
                    ref_lane = lane if (r == 0 and sl == 0) else j2 % p
                    same = ref_lane == lane
                    if r == 0:
                        area = (i - 1) if sl == 0 else (sl * seg + i - 1 if same else sl * seg - (1 if i == 0 else 0))
                    else:
                        area = (q - seg + i - 1) if same else (q - seg - (1 if i == 0 else 0))
                    x = (j1 * j1) >> 32
                    rel = area - 1 - ((area * x) >> 32)
                    begin = 0 if (r == 0 or sl == 3) else (sl + 1) * seg
                    ref = (begin + rel) % q
                    new = _compress(B[lane][prev], B[ref_lane][ref])
                    if r > 0:
                        new = [a ^ b for a, b in zip(new, B[lane][cur])]
                    B[lane][cur] = new

    c = B[0][q - 1][:]
    for lane in range(1, p):
        c = [a ^ b for a, b in zip(c, B[lane][q - 1])]
    return _h_prime(struct.pack("<128Q", *c), tag_len)


def self_test():
    """Known-answer tests from the RFCs."""
    # RFC 9106 §5.3, Argon2id.
    tag = argon2id(b"\x01" * 32, b"\x02" * 16, 3, 32, 4, 32, secret=b"\x03" * 8, ad=b"\x04" * 12)
    assert tag.hex() == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", tag.hex()
    # RFC 8439 §2.8.2, AEAD_CHACHA20_POLY1305.
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")
    out = chacha20poly1305_encrypt(key, nonce, aad, pt)
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", out[-16:].hex()
    assert chacha20poly1305_decrypt(key, nonce, aad, out) == pt
    # draft-irtf-cfrg-xchacha-03 §2.2.1, HChaCha20.
    sub = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927"))
    assert sub.hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", sub.hex()
    # RFC 5869 A.1, HKDF-SHA256.
    okm = hkdf_sha256(b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA)), 42)
    assert okm.hex().startswith("3cb25f25faacd57a90434f64d0362f2a"), okm.hex()


if __name__ == "__main__":
    self_test()
    print("primitives: all known-answer tests passed")
