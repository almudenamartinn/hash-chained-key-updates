"""LMS hash-based signatures (RFC 8554, NIST SP 800-208), enough for an emergency signing root:
key generation, signing and verification with SHA-256, n = 32, Winternitz w = 8.

Only hash calls: the satellite needs no code beyond SHA-256 to VERIFY (verify() below is the on-board
part; keygen() and sign() stay on the ground, offline). LMS is stateful: every leaf signs once.
The private key here is a plain object that remembers the next leaf; a real root keeps that counter
in an HSM. A tree of height 5 gives 32 signatures, which is 32 re-provisionings.

Sizes: public key 56 B; signature 1,292 B (height 5) or 1,452 B (height 10).
Written from the RFC's algorithms; NOT checked against the RFC's test vectors (appendix F): do that
before using it for anything but measuring. Do not use for real traffic.
"""
import hashlib, os, struct

N, W, P_CHAINS = 32, 8, 34                     # LMOTS_SHA256_N32_W8: 34 chains of up to 255 hashes
LMOTS_TYPE = 4                                 # lmots_sha256_n32_w8
LMS_TYPE = {5: 5, 10: 6, 15: 7, 20: 8}         # lms_sha256_m32_h5 .. h20
HEIGHT = {v: k for k, v in LMS_TYPE.items()}
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"
u32 = lambda x: struct.pack(">I", x)
u16 = lambda x: struct.pack(">H", x)
Hh = lambda *parts: hashlib.sha256(b"".join(parts)).digest()

PK_LEN = 4 + 4 + 16 + N                        # 56
sig_len = lambda h: 4 + (4 + N + N * P_CHAINS) + 4 + N * h


def _coefs(q_hash):
    """the 34 Winternitz digits: the 32 bytes of the hash and its 2-byte checksum"""
    return q_hash + u16(sum(255 - b for b in q_hash))


def _chain(I, q, i, x, start, end):
    for j in range(start, end):
        x = Hh(I, u32(q), u16(i), bytes([j]), x)
    return x


def _ots_secret(I, q, seed):
    return [Hh(I, u32(q), u16(i), b"\xff", seed) for i in range(P_CHAINS)]      # RFC 8554, appendix A


def _ots_public(I, q, seed):
    ys = [_chain(I, q, i, x, 0, 255) for i, x in enumerate(_ots_secret(I, q, seed))]
    return Hh(I, u32(q), D_PBLC, *ys)


class PrivateKey:
    def __init__(self, h, I, seed):
        self.h, self.I, self.seed, self.q = h, I, seed, 0
        leaves = 1 << h
        self.T = [None] * (2 * leaves)
        for q in range(leaves):
            self.T[leaves + q] = Hh(I, u32(leaves + q), D_LEAF, _ots_public(I, q, seed))
        for r in range(leaves - 1, 0, -1):
            self.T[r] = Hh(I, u32(r), D_INTR, self.T[2 * r], self.T[2 * r + 1])
        self.public = u32(LMS_TYPE[h]) + u32(LMOTS_TYPE) + I + self.T[1]


def keygen(h=5, I=None, seed=None):
    """(public key, private key). 2^h one-time keys; h = 5 takes about a second in pure Python."""
    sk = PrivateKey(h, I or os.urandom(16), seed or os.urandom(N))
    return sk.public, sk


def sign(sk, message):
    """signature with the next unused leaf; raises when the 2^h leaves are used up"""
    if sk.q >= 1 << sk.h:
        raise ValueError("LMS key exhausted: every leaf has signed once")
    q, sk.q = sk.q, sk.q + 1                   # advance the state BEFORE the signature leaves
    C = os.urandom(N)
    digits = _coefs(Hh(sk.I, u32(q), D_MESG, C, message))
    ys = [_chain(sk.I, q, i, x, 0, digits[i]) for i, x in enumerate(_ots_secret(sk.I, q, sk.seed))]
    r, path = (1 << sk.h) + q, []
    while r > 1:
        path.append(sk.T[r ^ 1]); r >>= 1
    return u32(q) + u32(LMOTS_TYPE) + C + b"".join(ys) + u32(LMS_TYPE[sk.h]) + b"".join(path)


def leaf_number(signature):
    """q, the number of the leaf that signed: it only grows, so it doubles as an anti-replay counter"""
    return struct.unpack(">I", signature[:4])[0]


def verify(public, message, signature):
    """True if `signature` is a valid LMS signature of `message` under `public` (hash calls only)"""
    try:
        if len(public) != PK_LEN:
            return False
        lms_type, ots_type = struct.unpack(">II", public[:8])
        I, root = public[8:24], public[24:]
        h = HEIGHT.get(lms_type)
        if h is None or ots_type != LMOTS_TYPE or len(signature) != sig_len(h):
            return False
        q, sig_ots_type = struct.unpack(">II", signature[:8])
        C, o = signature[8:8 + N], 8 + N
        ys = [signature[o + i * N:o + (i + 1) * N] for i in range(P_CHAINS)]
        o += N * P_CHAINS
        (sig_lms_type,) = struct.unpack(">I", signature[o:o + 4]); o += 4
        if sig_ots_type != ots_type or sig_lms_type != lms_type or q >= 1 << h:
            return False
        digits = _coefs(Hh(I, u32(q), D_MESG, C, message))
        kc = Hh(I, u32(q), D_PBLC, *[_chain(I, q, i, y, digits[i], 255) for i, y in enumerate(ys)])
        r = (1 << h) + q
        t = Hh(I, u32(r), D_LEAF, kc)
        for k in range(h):
            s = signature[o + k * N:o + (k + 1) * N]
            t = Hh(I, u32(r >> 1), D_INTR, s, t) if r & 1 else Hh(I, u32(r >> 1), D_INTR, t, s)
            r >>= 1
        return t == root
    except (struct.error, IndexError):
        return False
