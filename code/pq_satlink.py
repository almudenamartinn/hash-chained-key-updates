"""
pq_satlink.py -- what the trust model costs in post-quantum key establishment on a slow satellite link.

Two designs for post-quantum key establishment on CCSDS command links are compared:

  Triple-KEM (Huelsing, Lange and Weber; in CCSDS standardisation): each side holds the other's
             long-term public key, installed before launch.
  E2EQSS     (Wildfeuer et al.; ESA project): each side holds only the public key of a certification
             authority; long-term keys arrive in certificates, with a revocation status (OCSP).

Both authenticate with ML-KEM and not with signatures. This script runs each one for real over
local TCP (keys must match; every certificate, signature and key-confirmation tag must verify),
counts the bytes, and replays the measured message sizes through a frame-level model of two
satellite links: a half-duplex UHF AX.25 link and an asymmetric CCSDS telecommand/telemetry link.

  kem_pre         Triple-KEM
  kem_pre_update  Triple-KEM in which both sides also replace their long-term key
  e2e_routine     E2EQSS, certificates stored on board and revocation status still valid: handshake only
  e2e_refresh     E2EQSS, certificates stored, revocation status expired: fresh OCSP response + handshake
  e2e_first       E2EQSS, first contact (or stored state lost): certificate exchange with OCSP + handshake
  psk             a key exchange authenticated with a pre-shared symmetric key (reference: no public keys)
With PQ_SATLINK_REFERENCES=1 two more reference lines are added: an unauthenticated key exchange
(hybrid) and an internet-style handshake with ML-DSA signatures and certificates (sig_cert).

Triple-KEM follows the message layout of the paper (CANS 2025, Fig. 1 and Table 1): hybrid ML-KEM +
X25519 for the ephemeral key and for both long-term keys, authenticated encryption from the first
message on, and a 16-byte confirmation. Its packet sizes reproduce the published ones, plus a
2-byte key identifier in packet 1 so that the satellite can serve several ground operators. The
key schedule follows the Noise framework (chaining key, handshake hash, MixKey, EncryptAndHash),
on which PQNoise and Triple-KEM are built, with the two changes that the paper describes: the final
keys are derived only after the handshake is complete, and they are bound to the handshake hash.

E2EQSS follows what its authors publish (ESA 3S 2025 paper and slides): certificate exchange with
OCSP, then a handshake with two long-term ML-KEM keys (one per side, carried in ML-DSA
certificates), one ephemeral ML-KEM key, one ephemeral ECDH exchange, HKDF-SHA-384 and a
key-confirmation MAC from each side. Not published, and therefore OUR ASSUMPTIONS: which message
carries which field (we use: 1. ciphertext for the satellite's key, ephemeral ML-KEM key, ECDH
value; 2. ciphertext for the ephemeral key, ciphertext for mission control's key, ECDH value, MAC;
3. MAC), the curve (P-384 at category 3), the MAC length (HMAC-SHA-384, 48 bytes), a 2-byte key
identifier when the certificate is already stored, and that certificates and revocation statuses
may be stored between contacts. E2EQSS is specified at category 3 only; other categories are our
extension. The full specifications of both designs are not public: these are models of the
protocols and not interoperable implementations.

Research prototype: session keys are bound to the full transcript and confirmed by both sides.
Do not use for real traffic. Message sizes are measured; certificates follow the CCSDS X.509
profile (CCSDS 357.0-B-1); link and processing parameters are taken from the literature where a
source is given below and are assumptions otherwise.

Parameter sets: set the environment variable PQ_SATLINK_LEVEL to the NIST security category:
  3   ML-KEM-768 + ML-DSA-65: NIST's default and what E2EQSS uses (the default here)
  5   ML-KEM-1024 + ML-DSA-87: required for US national security systems (CNSA 2.0)
  1   the lowest sets, ML-KEM-512 (category 1) + ML-DSA-44 (category 2): kept to check the packet
      sizes against the Triple-KEM paper, which reports this set
Output files carry the number in their name.
"""
import copy
import hashlib
import hmac
import os
import socket
import struct
import threading
import numpy as np
import matplotlib.pyplot as plt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

LEVEL = int(os.environ.get("PQ_SATLINK_LEVEL", "3"))
# flight: ms per operation on the satellite's processor, ARM Cortex-M4 at 168 MHz (wolfSSL
#   benchmarks on an STM32 NUCLEO board). No X25519 figure is published there, so the P-256
#   figures are used for every elliptic-curve operation (slow for X25519, fast for P-384 and
#   P-521). The ground side is taken as instantaneous.
# curve: the curve of the ECDH exchange in the E2EQSS handshake (not named by its authors).
# triple_kem: packet sizes published by Huelsing, Lange and Weber, used only to check that
#   kem_pre and kem_pre_update are fair stand-ins for the published proposal.
SUITE = {
    1: dict(kem=ML_KEM_512, dsa=ML_DSA_44, kem_name="ML-KEM-512", dsa_name="ML-DSA-44", curve=ec.SECP256R1(),
            kem_oid="2.16.840.1.101.3.4.4.1", dsa_oid="2.16.840.1.101.3.4.3.17",
            flight={"kem_keygen": 4.032, "kem_encaps": 3.817, "kem_decaps": 5.051, "dsa_sign": 60.333,
                    "dsa_verify": 21.913, "dh_keygen": 5.594, "dh": 11.814},
            triple_kem=(1664, 1632, 16), triple_kem_update=(2496, 2480, 16)),
    3: dict(kem=ML_KEM_768, dsa=ML_DSA_65, kem_name="ML-KEM-768", dsa_name="ML-DSA-65", curve=ec.SECP384R1(),
            kem_oid="2.16.840.1.101.3.4.4.2", dsa_oid="2.16.840.1.101.3.4.3.18",
            flight={"kem_keygen": 6.519, "kem_encaps": 6.571, "kem_decaps": 8.333, "dsa_sign": 84.0,
                    "dsa_verify": 36.679, "dh_keygen": 5.594, "dh": 11.814},
            triple_kem=(2368, 2272, 16), triple_kem_update=None),
    5: dict(kem=ML_KEM_1024, dsa=ML_DSA_87, kem_name="ML-KEM-1024", dsa_name="ML-DSA-87", curve=ec.SECP521R1(),
            kem_oid="2.16.840.1.101.3.4.4.3", dsa_oid="2.16.840.1.101.3.4.3.19",
            flight={"kem_keygen": 10.723, "kem_encaps": 10.809, "kem_decaps": 13.128, "dsa_sign": 125.5,
                    "dsa_verify": 62.687, "dh_keygen": 5.594, "dh": 11.814},
            triple_kem=None, triple_kem_update=None),
}[LEVEL]
_KEM, _DSA, FLIGHT_MS, CURVE = SUITE["kem"], SUITE["dsa"], SUITE["flight"], SUITE["curve"]
ALGS = f"{SUITE['kem_name']} / {SUITE['dsa_name']}"

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
RUNS = 3000             # Monte Carlo runs per protocol and link
SEED = 2027

# The pass: the reference mission of mission_analysis.py (same folder), seen from its ground station
# above a minimum elevation. Altitude and elevation are taken from there, so that
# mission_analysis.reference_passes() returns the GMAT passes when the contact report is present.
import mission_analysis
ALT_KM, MIN_ELEV_DEG = mission_analysis.ALT_KM, mission_analysis.MIN_ELEV_DEG


def pass_geometry(alt_km=ALT_KM, min_elev_deg=MIN_ELEV_DEG):
    """(longest pass s, mean pass s, longest one-way delay s, durations) for a circular orbit, from
    simple geometry: the longest pass goes overhead; the mean is over passes whose ground track is
    offset from the station by anything up to the edge of visibility. Earth rotation is ignored.
    Used for the one-way delay and as a cross-check of the mission analysis."""
    re, mu, c = 6371.0, 398600.4418, 299792.458
    r, e = re + alt_km, np.radians(min_elev_deg)
    lam = np.arccos(re * np.cos(e) / r) - e                 # Earth-central angle to the edge of visibility
    rate = np.sqrt(mu / r ** 3)                             # orbital angular rate, rad/s
    offsets = np.linspace(0, lam, 2001)[:-1]
    durations = 2 * np.arccos(np.cos(lam) / np.cos(offsets)) / rate
    slant = np.sqrt(re ** 2 + r ** 2 - 2 * re * r * np.cos(lam))
    return float(durations[0]), float(durations.mean()), float(slant / c), durations


# Passes come from mission_analysis.py: the GMAT contact report of the reference mission when it is
# found, the built-in J2 model otherwise (mission_analysis.PASS_SOURCE says which).
GEO_MAX_S, GEO_MEAN_S, PROP_S, _ = pass_geometry()
PASSES_A_DAY, PASS_DURATIONS = mission_analysis.reference_passes(ALT_KM, MIN_ELEV_DEG)
PASS_MAX_S, PASS_S = float(PASS_DURATIONS.max()), float(PASS_DURATIONS.mean())
FADES_S = [0.5, 2.0, 5.0]    # mean length of a fade (s) tried for bursty loss, at the same average frame loss
RECOVERY = [(1.2e3, 0.05), (1.2e3, 0.20), (2.4e3, 0.05), (2.4e3, 0.20), (9.6e3, 0.20)]   # degraded links: (bit rate, frame loss)
BUDGET = 0.01           # share of a mean pass we accept to spend on key establishment (assumption)

# Satellite radio power (DC): 8 W while transmitting, 0.25 W while receiving (AAC SpaceQuest TRX-U
# UHF transceiver, as filed with the FCC). Used for the energy the satellite spends per handshake.
P_TX_W, P_RX_W = 8.0, 0.25
NOTE = os.environ.get("PQ_SATLINK_NOTE", "")    # optional extra line under every figure, e.g. "Preliminary."

# Links. The client is the ground side, so its messages travel on the uplink.
#   rate      information bit rate after channel coding (bit/s)
#   payload   data bytes per frame;  overhead  framing bytes per frame
#   fer       probability that a full-size frame is lost; shorter frames are lost less often
#   arq       "gbn": go-back-N with reject (AX.25 connected mode, CCSDS COP-1)
#             "sr":  lost frames are asked for again after the whole message (file-transfer style)
#   window    frames that may be outstanding;  t1  retransmission timer (s);  limit  tries per frame
#   ack_bytes size of the acknowledgement frame on the return link;  ack_extra  extra wait for it (s)
_AX25 = dict(rate=9.6e3, payload=256, overhead=20, fer=0.05, arq="gbn", window=7, t1=3.0, limit=10,
             ack_bytes=17, ack_extra=0.0)
LINKS = {
    # 9600 baud AX.25: 256-byte information field, 20 bytes of framing, window 7, T1 = 3 s, 10 tries
    # (AX.25 2.2 defaults and Birk et al., SSC25-P1-08, who measured 6.7% frame loss on a 9600 baud
    # GMSK link). Half-duplex; 10 ms to turn the radio around is the value reported for the
    # EnduroSat UHF Transceiver II user manual and still has to be checked against the manual.
    # 9.6 kbit/s GMSK with AX.25 in both directions is a common CubeSat set-up (Zeedan and Khattab,
    # IEEE Access 2023).
    "UHF AX.25": dict(duplex=False, turnaround=0.01, prop=PROP_S, up=_AX25, down=_AX25),
    # CCSDS TC uplink at 8 ksymbol/s with BCH (7 of 8 bytes carry data), COP-1 window 6, 3 tries,
    # acknowledgements in a CLCW every 1 s (mean wait 0.5 s); TM downlink at 2 Msymbol/s with
    # rate-1/3 Turbo and 446-byte frames (Kim and Seo, ePrint 2026/2354). TC frames up to 1024 bytes.
    # TM has no retransmission of its own: lost frames are asked for again by the layer above.
    # Frame loss: telecommand links are designed for codeword error rates down to about 1e-5
    # (Baldi et al., study on telecommand receivers); a 1024-byte frame is 147 codewords, so about
    # 0.15% of full frames are lost. The same value is assumed for the downlink.
    "CCSDS TC/TM": dict(duplex=True, turnaround=0.0, prop=PROP_S,
                        up=dict(rate=8e3 * 7 / 8, payload=1017, overhead=17, fer=0.0015, arq="gbn", window=6,
                                t1=2.0, limit=3, ack_bytes=0, ack_extra=0.5),
                        down=dict(rate=2e6 / 3, payload=434, overhead=16, fer=0.0015, arq="sr", window=0,
                                  t1=0.0, limit=10, ack_bytes=32, ack_extra=0.0)),
}
# prop: one-way delay at the edge of visibility, the longest of the pass.
# CCSDS uplink: 8 ksymbol/s, the lowest medium rate of CCSDS 401.0-B (4000 x 2^n symbol/s), with the 7/8 BCH code.
# CCSDS 401.0-B notes that telecommand rates are generally 4 ksymbol/s or less; the bit-rate sweep covers that.
STRESS_FER = 0.05       # frame loss used to stress the CCSDS link in the text results
SWEEP_TURN = [0.0, 0.01, 0.05, 0.1, 0.25, 0.5]     # radio turnaround times tried on the UHF link (s)
MAIN, SECOND = "UHF AX.25", "CCSDS TC/TM"
SWEEP_RATES = [1.2e3, 2.4e3, 4.8e3, 9.6e3, 19.2e3, 38.4e3, 100e3, 250e3, 1e6]
SWEEP_FER = [0.0, 0.01, 0.02, 0.05, 0.10, 0.15, 0.20]
SWEEP_RUNS = 600
BUDGETS_S = [1, 1.5, 2, 3.5, 5, 7, 10, 15, 20, 30]     # budgets tried for key establishment (s); no standard value exists
PASSES_PER_DAY = round(PASSES_A_DAY)     # whole passes per day over the reference station (3 for STF-1 over Wallops)
RENEW_EVERY = [("every pass", 1), ("once a day", PASSES_PER_DAY), ("once a week", 7 * PASSES_PER_DAY),
               ("once a month", 30 * PASSES_PER_DAY)]      # how often the handshake runs, in passes
REF_WINDOW_S = (10, 15)  # the one published figure found: a 10-15 s handshake window per satellite (arXiv 2607.23007)

NAMES = {"psk": "symmetric key (reference)",
         "kem_pre": "Triple-KEM",
         "kem_pre_update": "Triple-KEM + key update",
         "e2e_routine": "E2EQSS, routine",
         "e2e_refresh": "E2EQSS, revocation refresh",
         "e2e_first": "E2EQSS, first contact"}
LABELS = {"psk": "symmetric\nkey\n(reference)", "kem_pre": "Triple-KEM", "kem_pre_update": "Triple-KEM\n+ key update",
          "e2e_routine": "E2EQSS\nroutine", "e2e_refresh": "E2EQSS\nrevocation\nrefresh", "e2e_first": "E2EQSS\nfirst\ncontact",
          "hybrid": "no\nauthenti-\ncation", "sig_cert": "ML-DSA\nsignatures +\ncertificates"}
if os.environ.get("PQ_SATLINK_REFERENCES"):                 # two more reference lines, off by default
    NAMES.update({"hybrid": "no authentication (reference)", "sig_cert": "ML-DSA signatures + certificates"})
AUTHENTICATED = [p for p in NAMES if p != "hybrid"]
TRIPLE_KEM = ("kem_pre", "kem_pre_update")
E2EQSS = ("e2e_routine", "e2e_refresh", "e2e_first")
PARTS = ["key exchange", "authentication", "long-term key update", "certificates and revocation"]


# ------------------------------------------------------------------ helpers
def frame(*fields):
    """length-prefixed fields; returns bytes"""
    return b"".join(struct.pack(">I", len(f)) + f for f in fields)


def unframe(data):
    out, i = [], 0
    while i < len(data):
        n = struct.unpack(">I", data[i:i + 4])[0]; out.append(data[i + 4:i + 4 + n]); i += 4 + n
    return out


def derive(secrets, label, th=b""):
    """HKDF over all shared secrets, bound to a label and a transcript hash."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"pq-satlink " + label + th).derive(b"".join(secrets))


def tag(secrets, role, th):
    """key-confirmation tag: proves the sender derived the same secrets over the same transcript"""
    return hmac.new(derive(secrets, b"confirm"), role + th, hashlib.sha256).digest()


def check_tag(secrets, role, th, got):
    assert hmac.compare_digest(tag(secrets, role, th), got), f"{role.decode()} key confirmation failed"


_role = threading.local()                  # the satellite side runs in its own thread and is charged


def spend(op):
    if getattr(_role, "flight", False):
        _role.ms += FLIGHT_MS[op]


def take():
    """seconds of flight processing since the last call (0 on the ground side)"""
    ms, _role.ms = getattr(_role, "ms", 0.0), 0.0
    return ms / 1e3


class KEM:
    @staticmethod
    def keygen():
        spend("kem_keygen"); return _KEM.keygen()

    @staticmethod
    def encaps(ek):
        spend("kem_encaps"); return _KEM.encaps(ek)

    @staticmethod
    def decaps(dk, ct):
        spend("kem_decaps"); return _KEM.decaps(dk, ct)


_DSA_LOCK = threading.Lock()   # dilithium_py is not thread-safe: the ground and satellite threads
                               # verifying at the same time made e2e_refresh fail. Flight time is
                               # charged from fixed figures, so the lock changes no reported time.


class DSA:
    keygen = staticmethod(_DSA.keygen)

    @staticmethod
    def sign(sk, m):
        spend("dsa_sign")
        with _DSA_LOCK:
            return _DSA.sign(sk, m)

    @staticmethod
    def verify(pk, m, sig):
        spend("dsa_verify")
        with _DSA_LOCK:
            return _DSA.verify(pk, m, sig)


class Log(list):
    """messages of one handshake: (side, bytes, parts, flight processing before sending in s)"""
    tail = 0.0              # flight processing after the last message


# minimal ASN.1 DER, enough to build and read the certificates below
def der(tag, *content):
    body = b"".join(content)
    n = len(body)
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | len(nb)]) + nb) + body


def der_oid(dotted):
    a = [int(x) for x in dotted.split(".")]
    out = bytes([40 * a[0] + a[1]])
    for v in a[2:]:
        chunk = [v & 0x7F]
        while v > 0x7F:
            v >>= 7; chunk.insert(0, 0x80 | (v & 0x7F))
        out += bytes(chunk)
    return der(0x06, out)


def der_read(data):
    """list of (tag, value, whole element) for the elements in `data`"""
    out, i = [], 0
    while i < len(data):
        n, j = data[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F; n = int.from_bytes(data[j:j + k], "big"); j += k
        out.append((data[i], data[j:j + n], data[i:j + n])); i = j + n
    return out


SEQ, SET, INT, BITS, OCTETS, UTF8, GTIME = 0x30, 0x31, 0x02, 0x03, 0x04, 0x0C, 0x18
OID_KEM, OID_DSA = SUITE["kem_oid"], SUITE["dsa_oid"]
ALG_DSA = der(SEQ, der_oid(OID_DSA))


def der_name(cn):
    rdn = lambda oid, text: der(SET, der(SEQ, der_oid(oid), der(UTF8, text.encode())))
    return der(SEQ, rdn("2.5.4.6", "EU"), rdn("2.5.4.10", "Mission Operator"), rdn("2.5.4.3", cn))


class Wire:
    """A TCP socket that records the size and part of every message and keeps the handshake transcript."""
    def __init__(self, sock, log, side):
        self.s, self.log, self.side = sock, log, side
        self.t = b""        # every handshake message so far, in order (same on both sides)
        self.prev = b""     # transcript before the last received message

    def send(self, fields, parts):
        msg = frame(*fields)
        self.t += msg
        self.log.append((self.side, len(msg) + 4, parts, take()))   # logged before it leaves, so the log is always in the order sent
        self.s.sendall(struct.pack(">I", len(msg)) + msg)

    def recv(self):
        n = struct.unpack(">I", self.s.recv(4, socket.MSG_WAITALL))[0]
        buf = b""
        while len(buf) < n:
            buf += self.s.recv(n - len(buf))
        self.prev, self.t = self.t, self.t + buf
        return unframe(buf)

    def th_out(self, fields=()):
        """hash of the transcript plus the leading fields of the message being built"""
        return hashlib.sha256(self.t + frame(*fields)).digest()

    def th_in(self, fields=()):
        """hash of the transcript up to (and including) the leading fields of the last received message"""
        return hashlib.sha256(self.prev + frame(*fields)).digest()


def x25519():
    spend("dh_keygen")
    k = X25519PrivateKey.generate()
    return k, k.public_key().public_bytes(**RAW)


def dh(sk, peer):
    spend("dh")
    return sk.exchange(X25519PublicKey.from_public_bytes(peer))


# Hybrid KEM (ML-KEM + X25519), used for the ephemeral key and for both long-term keys.
# public key = ML-KEM key || X25519 key; ciphertext = ML-KEM ciphertext || X25519 key.
def hk_keygen():
    ek, dk = KEM.keygen()
    xsk, xpk = x25519()
    return ek + xpk, (dk, xsk)


def hk_encaps(pub):
    k, ct = KEM.encaps(pub[:-32])
    xsk, xpk = x25519()
    return k + dh(xsk, pub[-32:]), ct + xpk


def hk_decaps(priv, ct):
    dk, xsk = priv
    return KEM.decaps(dk, ct[:-32]) + dh(xsk, ct[-32:])


KEM_CT = len(_KEM.encaps(_KEM.keygen()[0])[1])              # size of an ML-KEM ciphertext
HK_CT = KEM_CT + 32                                         # size of a hybrid ciphertext


# E2EQSS-style handshake: one ephemeral ECDH exchange next to ML-KEM, HKDF-SHA-384, HMAC-SHA-384 confirmation
def ecdh_keygen():
    spend("dh_keygen")
    k = ec.generate_private_key(CURVE)
    return k, k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def ecdh(sk, peer):
    spend("dh")
    return sk.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVE, peer))


def e2e_keys(secrets, transcript):
    """(master secret, confirmation key) from all shared secrets, bound to everything sent so far"""
    okm = HKDF(algorithm=hashes.SHA384(), length=80, salt=None,
               info=b"pq-satlink E2EQSS model " + hashlib.sha384(transcript).digest()).derive(b"".join(secrets))
    return okm[:32], okm[32:]


def e2e_tag(kc, role, transcript):
    return hmac.new(kc, role + hashlib.sha384(transcript).digest(), hashlib.sha384).digest()


E2E_TAG = 48                                                # bytes of an HMAC-SHA-384 tag
NO_PSK = bytes(32)                                          # Triple-KEM without a pre-shared key


def hkdf2(ck, ikm):
    """the Noise HKDF with two outputs"""
    temp = hmac.new(ck, ikm, hashlib.sha256).digest()
    out1 = hmac.new(temp, b"\x01", hashlib.sha256).digest()
    return out1, hmac.new(temp, out1 + b"\x02", hashlib.sha256).digest()


class Noise:
    """Symmetric state of the Noise framework: a chaining key `ck` that collects every shared secret,
    a handshake hash `h` that collects everything sent, and the current encryption key `k`."""

    def __init__(self, name, prologue):
        self.h = self.ck = hashlib.sha256(name).digest()
        self.k, self.n = None, 0
        self.mix_hash(prologue)

    def mix_hash(self, data):
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, secret):
        self.ck, self.k = hkdf2(self.ck, secret)
        self.n = 0

    def enc(self, plaintext):
        """EncryptAndHash: AES-256-GCM (16-byte tag) under the current key, bound to the handshake hash"""
        ct = AESGCM(self.k).encrypt(self.n.to_bytes(12, "big"), plaintext, self.h)
        self.n += 1
        self.mix_hash(ct)
        return ct

    def dec(self, ct):
        plaintext = AESGCM(self.k).decrypt(self.n.to_bytes(12, "big"), ct, self.h)
        self.n += 1
        self.mix_hash(ct)
        return plaintext

    def split(self):
        """the two session keys (key_mc, key_sat), derived only at the end and bound to the handshake hash"""
        return b"".join(derive([pre], b"session", self.h) for pre in hkdf2(self.ck, b""))


NOISE_NAME = b"pq-satlink Triple-KEM model, " + ALGS.encode() + b" + X25519, AES-256-GCM, SHA-256"


def size(*fields):
    return sum(map(len, fields))


# ---------------------------------------------------------- long-term setup
CLIENT_ID, SERVER_ID = b"MCS-0001", b"SAT-0001"            # 8-byte identifiers; the client is the ground side
CA_PK, CA_SK = DSA.keygen()                                 # certification authority (trust anchor on both sides)

# Triple-KEM: long-term hybrid KEM keys (ML-KEM + X25519), pre-installed on the other side
SRV_KEM_EK, SRV_KEM_DK = hk_keygen()
CLI_KEM_EK, CLI_KEM_DK = hk_keygen()
# E2EQSS: long-term ML-KEM keys, carried in certificates
E_SRV_EK, E_SRV_DK = KEM.keygen()
E_CLI_EK, E_CLI_DK = KEM.keygen()
# Several ground operators: the satellite holds one public key per operator, pre-installed before
# launch. These are public keys, so the table holds no secrets. Packet 1 carries a 2-byte key
# identifier (the size of an SDLS security parameter index) that says which key to use. It is
# encrypted, so an eavesdropper cannot tell which operator is calling. The published Triple-KEM
# packets carry no identifier (one mission control).
KEY_ID = (1).to_bytes(2, "big")
KNOWN_KEM = {KEY_ID: CLI_KEM_EK, **{i.to_bytes(2, "big"): hk_keygen()[0] for i in (2, 3)}}


CA_NAME = der_name("Mission CA")
NOW = b"20270601120000Z"                                    # the date of the simulated contact, for validity checks
GROUND_NAMES, SAT_NAMES = (CLIENT_ID,), (SERVER_ID,)        # who each side is willing to talk to


def build_cert(serial, subject, key_oid, public_key):
    """X.509 v3 certificate in DER with the mandatory fields of the CCSDS profile (CCSDS 357.0-B-1,
    annex A): version, serial number, signature algorithm, issuer, validity in generalized time,
    subject, subject public key, and the CA's ML-DSA signature."""
    tbs = der(SEQ, der(0xA0, der(INT, b"\x02")), der(INT, bytes([serial])), ALG_DSA, CA_NAME,
              der(SEQ, der(GTIME, b"20270101000000Z"), der(GTIME, b"20320101000000Z")), der_name(subject),
              der(SEQ, der(SEQ, der_oid(key_oid)), der(BITS, b"\x00" + public_key)))
    return der(SEQ, tbs, ALG_DSA, der(BITS, b"\x00" + DSA.sign(CA_SK, tbs)))


def parse_cert(cert, names):
    """check the CA signature, the validity period and that the subject is one of `names`;
    return (subject common name, public key, serial number)"""
    tbs, _, sig = der_read(der_read(cert)[0][1])
    assert DSA.verify(CA_PK, tbs[2], sig[1][1:]), "certificate does not verify"
    _, serial, _, _, validity, subject, spki = der_read(tbs[1])
    not_before, not_after = (x[1] for x in der_read(validity[1]))
    assert not_before <= NOW <= not_after, "certificate is not valid today"
    cn = der_read(der_read(der_read(subject[1])[-1][1])[0][1])[1][1]
    assert cn in names, "certificate belongs to someone else"
    return cn, der_read(spki[1])[1][1][1:], serial[1]


def build_ocsp(serial):
    """OCSP response (RFC 6960) saying that certificate `serial` is good, signed by the CA.
    Only the ground side sends one: the ground checks the satellite's status with the CA directly."""
    cert_id = der(SEQ, der(SEQ, der_oid("2.16.840.1.101.3.4.2.1")), der(OCTETS, hashlib.sha256(CA_NAME).digest()),
                  der(OCTETS, hashlib.sha256(CA_PK).digest()), der(INT, bytes([serial])))
    single = der(SEQ, cert_id, der(0x80), der(GTIME, b"20270601000000Z"), der(0xA0, der(GTIME, b"20270602000000Z")))
    tbs = der(SEQ, der(0xA2, der(OCTETS, hashlib.sha1(CA_PK).digest())), der(GTIME, b"20270601000000Z"), der(SEQ, single))
    basic = der(SEQ, tbs, ALG_DSA, der(BITS, b"\x00" + DSA.sign(CA_SK, tbs)))
    return der(SEQ, der(0x0A, b"\x00"), der(0xA0, der(SEQ, der_oid("1.3.6.1.5.5.7.48.1.1"), der(OCTETS, basic))))


def check_ocsp(response, serial):
    basic = der_read(der_read(der_read(der_read(response)[0][1])[1][1])[0][1])[1][1]
    tbs, _, sig = der_read(der_read(basic)[0][1])
    assert DSA.verify(CA_PK, tbs[2], sig[1][1:]), "revocation status does not verify"
    cert_id, status, this_update, next_update = der_read(der_read(der_read(tbs[1])[2][1])[0][1])[:4]
    assert der_read(cert_id[1])[3][1] == serial and status[0] == 0x80, "certificate is not reported as good"
    assert this_update[1] <= NOW <= der_read(next_update[1])[0][1], "revocation status is out of date"


E_CLI_CERT = build_cert(1, CLIENT_ID.decode(), OID_KEM, E_CLI_EK)     # mission control's certificate
E_SRV_CERT = build_cert(2, SERVER_ID.decode(), OID_KEM, E_SRV_EK)     # the satellite's certificate
OCSP = build_ocsp(1)                                                  # revocation status of mission control's certificate
# Revocation status of the satellite's certificate. Mission control gets it from the CA over the
# ground network, so it is checked on the ground and never travels on the radio link (0 bytes).
SAT_OCSP = build_ocsp(2)
# What the satellite keeps after a first contact, if it stores certificates: the operator's
# verified key and the serial number of its certificate, under a 2-byte key identifier.
STORED = {KEY_ID: (E_CLI_EK, bytes([1]))}

# long-term ML-DSA keys and certificates (signature authentication, for reference)
SRV_DSA_PK, SRV_DSA_SK = DSA.keygen()
CLI_DSA_PK, CLI_DSA_SK = DSA.keygen()
CLI_DSA_CERT = build_cert(3, CLIENT_ID.decode(), OID_DSA, CLI_DSA_PK)
SRV_DSA_CERT = build_cert(4, SERVER_ID.decode(), OID_DSA, SRV_DSA_PK)

PSK = os.urandom(32)
KNOWN_PSK = {CLIENT_ID: PSK}


# --------------------------------------------------------------- protocols
# Every protocol ends with the session key = HKDF(all secrets, hash of the whole transcript).
# The authenticated ones add a key-confirmation tag in each direction.

def client(proto, w):
    if proto in E2EQSS:
        if proto == "e2e_first":                            # stage 2 of E2EQSS: certificate exchange
            mine = [CLIENT_ID, E_CLI_CERT, OCSP]
            w.send(mine, {"certificates and revocation": size(*mine)})
            sid, s_cert = w.recv()
            cn, peer, sat_serial = parse_cert(s_cert, SAT_NAMES)
            assert cn == sid, "identity and certificate do not agree"
            kid = b""
        else:                                               # both certificates are stored from an earlier contact
            if proto == "e2e_refresh":                      # only the revocation status is renewed
                w.send([OCSP], {"certificates and revocation": len(OCSP)})
            peer, kid, sat_serial = E_SRV_EK, KEY_ID, bytes([2])
        check_ocsp(SAT_OCSP, sat_serial)                    # is the satellite's certificate revoked? asked on the ground, not on the link
        # stage 3, message 1: [key id] || c_sat || ephemeral ML-KEM key || ECDH value
        ek_e, dk_e = KEM.keygen()                           # ephemeral: forward secrecy
        xk, xp = ecdh_keygen()
        ss_sat, c_sat = KEM.encaps(peer)                    # only the real satellite can open this
        w.send([kid + c_sat + ek_e + xp], {"key exchange": len(ek_e) + len(xp), "authentication": len(c_sat) + len(kid)})
        # message 2: c_e || c_mc || ECDH value || MAC
        (m2,) = w.recv()
        body, s_tag = m2[:-E2E_TAG], m2[-E2E_TAG:]
        c_e, c_mc, sxp = body[:KEM_CT], body[KEM_CT:2 * KEM_CT], body[2 * KEM_CT:]
        secrets = [ss_sat, KEM.decaps(dk_e, c_e), ecdh(xk, sxp), KEM.decaps(E_CLI_DK, c_mc)]   # only the real mission control can open c_mc
        ms, kc = e2e_keys(secrets, w.prev + body)
        assert hmac.compare_digest(e2e_tag(kc, b"satellite", w.prev + body), s_tag), "satellite key confirmation failed"
        # message 3: MAC
        w.send([e2e_tag(kc, b"mission control", w.t)], {"authentication": E2E_TAG})
        return ms

    if proto not in TRIPLE_KEM:
        xk, xp = x25519()
        ek, dk = KEM.keygen()                               # ephemeral: forward secrecy
        kx = {"key exchange": 32 + len(ek)}

    if proto == "hybrid":
        w.send([xp, ek], kx)
        sxp, ct = w.recv()
        return derive([dh(xk, sxp), KEM.decaps(dk, ct)], b"session", w.th_out())

    if proto in TRIPLE_KEM:
        peer = SRV_KEM_EK                                   # pre-installed before launch
        new = hk_keygen()[0] if proto == "kem_pre_update" else b""      # mission control's next long-term key
        st = Noise(NOISE_NAME, b"")
        st.mix_hash(peer)                                   # the satellite's long-term key
        st.mix_key(NO_PSK)
        # packet 1: Enc_psk( c_sat ) || Enc_k1( key id || pk_e || [pk_mc_new] )
        pk_e, sk_e = hk_keygen()                            # ephemeral: forward secrecy
        ss_sat, c_sat = hk_encaps(peer)                     # only the real satellite can open this
        p1 = st.enc(c_sat)
        st.mix_key(ss_sat)
        p1 += st.enc(KEY_ID + pk_e + new)
        st.mix_hash(CLI_KEM_EK)                             # mission control's long-term key
        w.send([p1], {"key exchange": len(pk_e), "authentication": len(c_sat) + 32 + len(KEY_ID), "long-term key update": len(new)})
        # packet 2: Enc_k1( c_e ) || Enc_k2( c_mc ) || [Enc_k3( pk_sat_new )]
        (p2,) = w.recv()
        n = HK_CT + 16
        st.mix_key(hk_decaps(sk_e, st.dec(p2[:n])))
        st.mix_key(hk_decaps(CLI_KEM_DK, st.dec(p2[n:2 * n])))          # only the real mission control can open this
        if p2[2 * n:]:
            st.dec(p2[2 * n:])                              # the satellite's next long-term key
        # packet 3: Enc_k3( nothing ): 16 bytes that confirm the keys
        w.send([st.enc(b"")], {"authentication": 16})
        return st.split()

    elif proto == "psk":
        w.send([CLIENT_ID, xp, ek], {**kx, "authentication": len(CLIENT_ID)})
        sxp, ct, s_tag = w.recv()
        secrets = [dh(xk, sxp), KEM.decaps(dk, ct), PSK]
        check_tag(secrets, b"server", w.th_in([sxp, ct]), s_tag)
        c_tag = tag(secrets, b"client", w.th_out())
        w.send([c_tag], {"authentication": len(c_tag)})

    elif proto == "sig_cert":
        w.send([xp, ek], kx)
        sxp, ct, s_cert, s_sig, s_tag = w.recv()
        secrets = [dh(xk, sxp), KEM.decaps(dk, ct)]
        _, spk, _ = parse_cert(s_cert, SAT_NAMES)
        assert DSA.verify(spk, b"server" + w.th_in([sxp, ct, s_cert]), s_sig), "server signature does not verify"
        check_tag(secrets, b"server", w.th_in([sxp, ct, s_cert, s_sig]), s_tag)
        c_sig = DSA.sign(CLI_DSA_SK, b"client" + w.th_out([CLI_DSA_CERT]))
        c_tag = tag(secrets, b"client", w.th_out([CLI_DSA_CERT, c_sig]))
        w.send([CLI_DSA_CERT, c_sig, c_tag], {"certificates and revocation": len(CLI_DSA_CERT),
                                              "authentication": len(c_sig) + len(c_tag)})

    return derive(secrets, b"session", w.th_out())


def server(proto, w):
    msg = w.recv()
    if proto in E2EQSS:
        peer = None
        if proto == "e2e_first":                            # certificate exchange
            cid, cert, status = msg
            cn, peer, serial = parse_cert(cert, GROUND_NAMES)
            assert cn == cid, "identity and certificate do not agree"
            check_ocsp(status, serial)
            w.send([SERVER_ID, E_SRV_CERT], {"certificates and revocation": len(SERVER_ID) + len(E_SRV_CERT)})
            msg = w.recv()
        elif proto == "e2e_refresh":                        # stored certificate, fresh status
            check_ocsp(msg[0], STORED[KEY_ID][1])
            msg = w.recv()
        (m1,) = msg
        if peer is None:                                    # look up the operator's stored key
            peer, m1 = STORED[m1[:2]][0], m1[2:]
        c_sat, ek_e, cxp = m1[:KEM_CT], m1[KEM_CT:KEM_CT + len(E_SRV_EK)], m1[KEM_CT + len(E_SRV_EK):]
        ss_sat = KEM.decaps(E_SRV_DK, c_sat)
        ss_e, c_e = KEM.encaps(ek_e)
        xk, xp = ecdh_keygen()
        ss_mc, c_mc = KEM.encaps(peer)                      # only the real mission control can open this
        body = c_e + c_mc + xp
        ms, kc = e2e_keys([ss_sat, ss_e, ecdh(xk, cxp), ss_mc], w.t + body)
        s_tag = e2e_tag(kc, b"satellite", w.t + body)
        w.send([body + s_tag], {"key exchange": len(c_e) + len(xp), "authentication": len(c_mc) + E2E_TAG})
        (c_tag,) = w.recv()
        assert hmac.compare_digest(e2e_tag(kc, b"mission control", w.prev), c_tag), "mission control key confirmation failed"
        return ms

    if proto not in TRIPLE_KEM:
        xk, xp = x25519()

    if proto == "hybrid":
        cxp, ek = msg
        k, ct = KEM.encaps(ek)
        w.send([xp, ct], {"key exchange": 32 + len(ct)})
        return derive([dh(xk, cxp), k], b"session", w.th_out())

    if proto in TRIPLE_KEM:
        (p1,) = msg
        st = Noise(NOISE_NAME, b"")
        st.mix_hash(SRV_KEM_EK)
        st.mix_key(NO_PSK)
        n = HK_CT + 16
        st.mix_key(hk_decaps(SRV_KEM_DK, st.dec(p1[:n])))
        body = st.dec(p1[n:])                               # key id, pk_e, and mission control's next key if sent
        peer, body = KNOWN_KEM[body[:2]], body[2:]          # look up the operator's pre-installed key
        st.mix_hash(peer)
        pk_e = body[:len(SRV_KEM_EK)]
        ss_e, c_e = hk_encaps(pk_e)
        p2 = st.enc(c_e)
        st.mix_key(ss_e)
        ss_mc, c_mc = hk_encaps(peer)                       # only the real mission control can open this
        p2 += st.enc(c_mc)
        st.mix_key(ss_mc)
        newbox = st.enc(hk_keygen()[0]) if proto == "kem_pre_update" else b""       # the satellite's next long-term key
        w.send([p2 + newbox], {"key exchange": len(c_e), "authentication": len(c_mc) + 32, "long-term key update": len(newbox)})
        (confirm,) = w.recv()
        st.dec(confirm)
        return st.split()

    elif proto == "psk":
        cid, cxp, ek = msg
        k, ct = KEM.encaps(ek)
        secrets = [dh(xk, cxp), k, KNOWN_PSK[cid]]
        s_tag = tag(secrets, b"server", w.th_out([xp, ct]))
        w.send([xp, ct, s_tag], {"key exchange": 32 + len(ct), "authentication": len(s_tag)})
        (c_tag,) = w.recv()
        check_tag(secrets, b"client", w.th_in(), c_tag)

    elif proto == "sig_cert":
        cxp, ek = msg
        k, ct = KEM.encaps(ek)
        secrets = [dh(xk, cxp), k]
        head = [xp, ct, SRV_DSA_CERT]
        s_sig = DSA.sign(SRV_DSA_SK, b"server" + w.th_out(head))
        s_tag = tag(secrets, b"server", w.th_out(head + [s_sig]))
        w.send(head + [s_sig, s_tag], {"key exchange": 32 + len(ct), "certificates and revocation": len(SRV_DSA_CERT),
                                       "authentication": len(s_sig) + len(s_tag)})
        c_cert, c_sig, c_tag = w.recv()
        _, cpk, _ = parse_cert(c_cert, GROUND_NAMES)
        assert DSA.verify(cpk, b"client" + w.th_in([c_cert]), c_sig), "client signature does not verify"
        check_tag(secrets, b"client", w.th_in([c_cert, c_sig]), c_tag)

    return derive(secrets, b"session", w.th_out())


def handshake(proto):
    lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
    log, res = Log(), {}

    def srv():
        _role.flight, _role.ms = True, 0.0        # this thread is the satellite: charge its processing
        conn, _ = lst.accept()
        try:
            res["server"] = server(proto, Wire(conn, log, "server"))
        except Exception as e:                    # report instead of leaving the client waiting
            res["server"] = e
        log.tail = take()
        conn.close()

    th = threading.Thread(target=srv); th.start()
    c = socket.create_connection(lst.getsockname())
    try:
        res["client"] = client(proto, Wire(c, log, "client"))
    except Exception:
        c.close()                                 # the ground side refused: hang up, so that the satellite side stops waiting
        raise
    finally:
        th.join(); c.close(); lst.close()
    if isinstance(res["server"], Exception):
        raise res["server"]
    assert res["client"] == res["server"], "keys do not match"
    return log


# --------------------------------------------------------------- link model
def frame_plan(nbytes, d):
    """air time and loss probability of each frame of one message"""
    n = max(1, -(-nbytes // d["payload"]))
    sizes = np.full(n, d["payload"] + d["overhead"], dtype=float)
    sizes[-1] = nbytes - (n - 1) * d["payload"] + d["overhead"]
    ber = 1 - (1 - d["fer"]) ** (1 / ((d["payload"] + d["overhead"]) * 8))     # bit error rate behind `fer`
    return sizes * 8 / d["rate"], 1 - (1 - ber) ** (sizes * 8)


class Fade:
    """Bursty loss: the channel alternates between good and faded (a two-state Gilbert-Elliott model
    in continuous time). A frame is lost if the channel is faded when it starts or when it ends.
    The share of time spent in a fade is set so that a full frame is lost with probability `fer`,
    the same average loss as in the independent model; `tau` is the mean length of a fade in seconds."""

    def __init__(self, fer, frame_s, tau, rng):
        self.rng, self.tau = rng, tau
        lo, hi = 0.0, fer
        for _ in range(60):                                 # share of time in a fade that gives the wanted frame loss
            pi = (lo + hi) / 2
            lo, hi = (pi, hi) if self._loss(pi, frame_s) < fer else (lo, pi)
        self.pi = pi
        self.bad = rng.random() < pi

    def _rate(self, pi):
        return 1 / (self.tau * (1 - pi))                    # sum of the two transition rates

    def _loss(self, pi, frame_s):
        return pi + (1 - pi) * pi * (1 - np.exp(-self._rate(pi) * frame_s))

    def step(self, dt):
        """let time pass"""
        k = np.exp(-self._rate(self.pi) * dt)
        p_bad = self.pi + (1 - self.pi) * k if self.bad else self.pi * (1 - k)
        self.bad = self.rng.random() < p_bad

    def frames(self, air):
        """which of these frames, sent one after the other, are lost"""
        out = np.zeros(len(air), bool)
        for n, a in enumerate(air):
            before = self.bad
            self.step(a)
            out[n] = before or self.bad
        return out


def send_gbn(air, pfail, d, link, ack_wait, rng):
    """Go-back-N with reject. Frames go out in windows. When a frame is lost, the receiver notices
    at the next frame that does arrive and sends a reject; everything from the lost frame on is sent
    again. If nothing after the lost frame arrives, the sender waits for its timer T1."""
    n, i, t, tx, tries = len(air), 0, 0.0, 0.0, {}
    fade = link.get("_fade")                                # bursty loss, if the link asks for it
    while i < n:
        j = min(i + d["window"], n)
        lost = fade.frames(air[i:j]) if fade else rng.random(j - i) < pfail[i:j]
        if not lost.any():
            t += air[i:j].sum(); tx += air[i:j].sum()
            i = j
            if i < n:
                t += ack_wait                               # window is full: wait for the acknowledgement
            continue
        first = int(np.argmax(lost))                        # first lost frame of this window
        f = i + first
        tries[f] = tries.get(f, 0) + 1
        if tries[f] >= d["limit"]:
            return float("inf"), tx                         # link layer gives up: the handshake fails
        later = np.flatnonzero(~lost[first + 1:])
        sent = air[i:f + 2 + int(later[0])].sum() if len(later) and link["duplex"] else air[i:j].sum()
        tx += sent
        wait = d["t1"] if len(later) == 0 else ack_wait     # nothing arrived after it: timer. Otherwise the reject
        t += sent + wait                                    # arrives (half-duplex: it is heard after the burst)
        if fade:
            fade.step(wait)
        i = f
    return t, tx


def send_sr(air, pfail, d, link, ack_wait, rng):
    """Whole message is sent; lost frames are asked for again, one round per request."""
    copies = rng.geometric(1 - pfail)
    tx = float((copies * air).sum())
    return tx + (copies.max() - 1) * ack_wait, tx


def handshake_time(log, link, rng):
    """(seconds until both sides hold a confirmed key, seconds the satellite spent transmitting);
    the time is inf if the link layer gives up"""
    t, sat_tx, prev = 0.0, 0.0, None
    if link.get("fade_s"):                                  # one channel for both directions of a half-duplex link
        u = link["up"]
        link["_fade"] = Fade(u["fer"], (u["payload"] + u["overhead"]) * 8 / u["rate"], link["fade_s"], rng)
    for side, nbytes, _, proc in log:
        d, back = (link["up"], link["down"]) if side == "client" else (link["down"], link["up"])
        turn = 0.0 if link["duplex"] else link["turnaround"]
        ack_wait = 2 * link["prop"] + d["ack_bytes"] * 8 / back["rate"] + d["ack_extra"] + 2 * turn
        if prev is not None and prev != side:
            t += turn                                       # the radio changes direction
        air, pfail = frame_plan(nbytes, d)
        dt, tx = (send_gbn if d["arq"] == "gbn" else send_sr)(air, pfail, d, link, ack_wait, rng)
        t += proc + dt + link["prop"]
        if side == "server":
            sat_tx += tx
        prev = side
    return t + log.tail, sat_tx


def link_checks(rng, runs=40000):
    """Compare the link simulation with exact formulas in the three cases that have one.
    Returns (name, simulated seconds, exact seconds) for each."""
    d = dict(_AX25, limit=10 ** 9)
    link = {"duplex": False}
    air, p = frame_plan(4680, d)
    n, ack = len(air), 0.2
    out = []
    # 1. no loss: air time plus one wait for each full window
    t = send_gbn(air, p * 0, d, link, ack, rng)[0]
    out.append(("go-back-N without loss", t, air.sum() + (-(-n // d["window"]) - 1) * ack))
    # 2. window of one frame (stop and wait): every loss costs one frame and one timer T1
    d1 = dict(d, window=1)
    t = np.mean([send_gbn(air, p, d1, link, ack, rng)[0] for _ in range(runs)])
    out.append(("go-back-N with a window of 1", t, (air / (1 - p)).sum() + d["t1"] * (p / (1 - p)).sum() + (n - 1) * ack))
    # 3. selective repeat: every frame is sent 1/(1-p) times on average
    t = np.mean([send_sr(air, p, d, link, ack, rng)[1] for _ in range(runs)])
    out.append(("selective repeat, air time", t, (air / (1 - p)).sum()))
    return out


def simulate(log, link, rng, runs=RUNS):
    """arrays of handshake time and of satellite transmit time over `runs` trials"""
    out = np.array([handshake_time(log, link, rng) for _ in range(runs)])
    return out[:, 0], out[:, 1]


def setup_times(log, link, rng, runs=RUNS):
    return simulate(log, link, rng, runs)[0]


def energy_j(t, sat_tx):
    """energy the satellite's radio spends on one handshake (acknowledgement frames it sends are ignored)"""
    return P_TX_W * sat_tx + P_RX_W * (t - sat_tx)


def variant(link, **changes):
    """copy of a link with fields changed in the listed directions, e.g. variant(l, up=dict(rate=1200))"""
    out = copy.deepcopy(link)
    for direction, fields in changes.items():
        out[direction].update(fields)
    return out


def at_rate(d, rate):
    """fields of one direction of a link at another bit rate. The retransmission timer keeps its value
    up to the nominal bit rate and shortens in proportion above it, as a radio's timer is set to the
    link speed (AX.25 derives it from the measured round-trip time)."""
    return dict(rate=rate, t1=d["t1"] * min(1.0, d["rate"] / rate))


def crossover(rates, secs, budget_s):
    """lowest bit rate at which the median time fits the budget (log-log interpolation)"""
    r, s = np.log(np.array(rates)), np.log(np.array(secs))
    if secs[0] <= budget_s:
        return rates[0]
    for i in range(1, len(rates)):
        if secs[i] <= budget_s:
            return float(np.exp(r[i - 1] + (np.log(budget_s) - s[i - 1]) * (r[i] - r[i - 1]) / (s[i] - s[i - 1])))
    return float("nan")


# --------------------------------------------------------------------- main
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
GREY, BLUE, ORANGE, AQUA, YELLOW = "#9a9a9a", "#257de0", "#f47230", "#00b894", "#f2a600"
LINE_COL = {"e2e_first": ORANGE, "e2e_refresh": YELLOW, "e2e_routine": BLUE, "kem_pre": AQUA, "psk": GREY}
LINES = ["e2e_first", "e2e_refresh", "e2e_routine", "kem_pre", "psk"]        # psk is the dashed reference line
LINK_COL = {MAIN: BLUE, SECOND: ORANGE}


def style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(AXIS)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.yaxis.label.set_color(INK2); ax.xaxis.label.set_color(INK2)
    ax.title.set_color(INK)


def main():
    rng = np.random.default_rng(SEED)
    budget_s = BUDGET * PASS_S
    uhf, ccsds = LINKS[MAIN], LINKS[SECOND]

    logs = {}
    for p in NAMES:
        for _ in range(5):                       # repeat: keys must match every time
            logs[p] = handshake(p)
    lines = ["Real handshakes over local TCP: keys matched and all certificates, signatures and "
             "key-confirmation tags verified in 5/5 runs each.", ""]
    parts, total, up_b, down_b, flight = {}, {}, {}, {}, {}
    for p, log in logs.items():
        tot = sum(b for _, b, _, _ in log)
        pr = dict.fromkeys(PARTS, 0)
        for _, _, d, _ in log:
            for k, v in d.items():
                pr[k] += v
        pr["framing"] = tot - sum(pr.values())
        parts[p], total[p] = pr, tot
        up_b[p] = sum(b for side, b, _, _ in log if side == "client"); down_b[p] = tot - up_b[p]
        flight[p] = sum(c for _, _, _, c in log) + log.tail
        lines.append(f"{NAMES[p]:34s} {len(log)} msgs {tot:6,d} B (uplink {up_b[p]:6,d}, downlink {down_b[p]:6,d}) | "
                     f"key exchange {pr['key exchange']:5,d} | authentication {pr['authentication']:5,d} | "
                     f"certificates {pr['certificates and revocation']:6,d} | satellite processing {flight[p] * 1e3:4.0f} ms")
    lines.append("")
    for p, key in (("kem_pre", "triple_kem"), ("kem_pre_update", "triple_kem_update")):
        if SUITE[key]:
            here = [b - 8 for _, b, _, _ in logs[p]]              # without this script's 8 bytes of framing per message
            ok = here == [SUITE[key][0] + len(KEY_ID), *SUITE[key][1:]]
            lines.append(f"Check against the published Triple-KEM packet sizes ({NAMES[p]}): published "
                         f"{'/'.join(map(str, SUITE[key]))}, here {'/'.join(map(str, here))} "
                         f"({'equal apart from' if ok else 'DIFFERENT beyond'} the {len(KEY_ID)}-byte key identifier in packet 1).")
    lines += ["", "Link model checked against exact formulas (simulated / exact):"]
    lines += [f"    {name:<30} {sim:7.3f} s / {exact:7.3f} s ({sim / exact - 1:+.2%})" for name, sim, exact in link_checks(rng)]
    lines += ["", f"Passes from mission_analysis.py ({mission_analysis.REFERENCE[0]} orbit at {ALT_KM:g} km, {mission_analysis.REFERENCE[1]}, "
              f"minimum elevation {MIN_ELEV_DEG:g} deg): {PASSES_A_DAY:.1f} passes a day, longest pass {PASS_MAX_S:.0f} s, mean pass {PASS_S:.0f} s, "
              f"one-way delay up to {PROP_S * 1e3:.1f} ms. Budget: {BUDGET:.0%} of the mean pass = {budget_s:.1f} s.",
              f"Pass source: {mission_analysis.PASS_SOURCE}. {len(PASS_DURATIONS)} passes in {mission_analysis.DAYS} days, "
              f"shortest {PASS_DURATIONS.min():.1f} s, median {np.median(PASS_DURATIONS):.0f} s, "
              f"{int((PASS_DURATIONS < mission_analysis.MIN_PASS_S).sum())} passes under {mission_analysis.MIN_PASS_S:.0f} s.",
              f"Cross-check with simple geometry (no Earth rotation): longest pass {GEO_MAX_S:.0f} s, mean pass {GEO_MEAN_S:.0f} s."]

    sims = {(l, p): simulate(logs[p], link, rng) for l, link in LINKS.items() for p in NAMES}
    times = {k: v[0] for k, v in sims.items()}

    def energy(p, l):
        t, tx = sims[(l, p)]
        ok = np.isfinite(t)
        return float(np.median(energy_j(t[ok], tx[ok])))

    med = lambda p, l=MAIN: float(np.median(times[(l, p)]))
    p95 = lambda p, l=MAIN: float(np.percentile(times[(l, p)], 95))
    done = lambda p, l=MAIN: float(np.isfinite(times[(l, p)]).mean())
    for l, link in LINKS.items():
        u, d = link["up"], link["down"]
        lines += ["", f"{l}: uplink {u['rate'] / 1e3:g} kbit/s, downlink {d['rate'] / 1e3:g} kbit/s, "
                  f"{u['fer']:.2%} loss of a full frame, {'full' if link['duplex'] else 'half'}-duplex.",
                  f"    {'':34s} {'median':>8s} {'95th':>8s} {'of pass':>8s} {'completed':>10s} {'sat. energy':>12s}"]
        for p in NAMES:
            lines.append(f"    {NAMES[p]:34s} {med(p, l):7.2f}s {p95(p, l):7.2f}s {med(p, l) / PASS_S:8.1%} {done(p, l):10.1%} "
                         f"{energy(p, l):10.1f} J")

    # sensitivity to bit rate, and the bit rate each option needs to fit the budget
    def sweep_rate(link, directions):
        out = {(p, r): float(np.median(setup_times(logs[p], variant(link, **{d: at_rate(link[d], r) for d in directions}), rng, SWEEP_RUNS)))
               for p in NAMES for r in SWEEP_RATES}
        return out, {p: crossover(SWEEP_RATES, [out[(p, r)] for r in SWEEP_RATES], budget_s) for p in NAMES}

    sweep, need = sweep_rate(uhf, ("up", "down"))
    sweep2, need2 = sweep_rate(ccsds, ("up",))
    for title, sw in ((f"{MAIN}: median seconds by bit rate in kbit/s (both directions)", sweep),
                      (f"{SECOND}: median seconds by UPLINK bit rate in kbit/s (downlink unchanged)", sweep2)):
        lines += ["", title, "    " + " " * 34 + "".join(f"{r / 1e3:>8g}" for r in SWEEP_RATES)]
        for p in NAMES:
            lines.append(f"    {NAMES[p]:34s}" + "".join(f"{sw[(p, r)]:8.2f}" for r in SWEEP_RATES))
    lines += ["", f"Bit rate needed to keep key establishment under {BUDGET:.0%} of a mean pass ({budget_s:.1f} s):",
              f"    {'':34s} {MAIN:>14s} {SECOND + ' uplink':>20s}"]
    for p in AUTHENTICATED:
        lines.append(f"    {NAMES[p]:34s} {need[p] / 1e3:9.1f} kbit/s {need2[p] / 1e3:15.1f} kbit/s")

    # how the answer moves with the budget
    def need_at(p, b):
        secs = [sweep[(p, r)] for r in SWEEP_RATES]
        return float("-inf") if secs[0] <= b else crossover(SWEEP_RATES, secs, b)    # -inf: fits even at the lowest rate tried; nan: not even at the highest
    bneed = {(p, b): need_at(p, b) for p in AUTHENTICATED for b in BUDGETS_S}
    ratios = [bneed[("e2e_first", b)] / bneed[("kem_pre", b)] for b in BUDGETS_S]
    ratios = [x for x in ratios if np.isfinite(x) and x > 0]
    cell = lambda v: (f"{'>' + format(SWEEP_RATES[-1] / 1e3, 'g'):>8s}" if v != v else
                      f"{'<' + format(SWEEP_RATES[0] / 1e3, 'g'):>8s}" if v < 0 else f"{v / 1e3:8.1f}")
    lines += ["", f"{MAIN}: bit rate needed (kbit/s) by budget for key establishment in seconds "
                  f"(share of a mean pass: " + ", ".join(f"{b:.3g} s = {b / PASS_S:.1%}" for b in (BUDGETS_S[0], budget_s, 10, BUDGETS_S[-1])) + "):",
              f"    {'':34s}" + "".join(f"{b:8g}" for b in BUDGETS_S)]
    for p in AUTHENTICATED:
        lines.append(f"    {NAMES[p]:34s}" + "".join(cell(bneed[(p, b)]) for b in BUDGETS_S))
    lines.append(f"    E2EQSS at first contact needs {min(ratios):.1f} to {max(ratios):.1f} times the bit rate of Triple-KEM "
                 f"(highest at the tightest budgets, where fixed delays such as processing and turnaround count).")

    # bursty loss: the same average frame loss, but arriving in fades
    lines += ["", f"{MAIN}: bursty loss at the same average loss of a full frame ({uhf['up']['fer']:.0%}): median / 95th percentile seconds, "
                  f"by mean length of a fade (a full frame lasts {(uhf['up']['payload'] + uhf['up']['overhead']) * 8 / uhf['up']['rate']:.2f} s):",
              f"    {'':34s}{'independent':>20s}" + "".join(f"{f'{f:g} s fades':>20s}" for f in FADES_S)]
    for p in AUTHENTICATED:
        row = f"{np.median(times[(MAIN, p)]):11.1f} /{np.percentile(times[(MAIN, p)], 95):6.1f}"
        for f in FADES_S:
            bl = copy.deepcopy(uhf); bl["fade_s"] = f
            t = setup_times(logs[p], bl, rng, 1500)
            row += f"{np.median(t):11.1f} /{np.percentile(t, 95):6.1f}" + ("" if np.isfinite(t).all() else "*")
        lines.append(f"    {NAMES[p]:34s}" + row)
    lines.append("    * some handshakes failed: a frame was lost more often than the link layer retries")

    # recovery: one handshake on a degraded link, started at the beginning of a pass. Does it finish before the pass ends?
    lines += ["", f"{MAIN}, recovery on a degraded link: median time, and the chance that a handshake started at the beginning of a pass "
                  f"finishes within that pass (pass lengths from the mission analysis: {PASS_DURATIONS.min():.0f} to {PASS_MAX_S:.0f} s):",
              f"    {'':34s}" + "".join(f"{f'{r / 1e3:g} kbit/s, {x:.0%} loss':>22s}" for r, x in RECOVERY)]
    rec = {}
    for p in AUTHENTICATED:
        row = ""
        for r, x in RECOVERY:
            t = setup_times(logs[p], variant(uhf, up=dict(at_rate(uhf["up"], r), fer=x), down=dict(at_rate(uhf["down"], r), fer=x)), rng, 1500)
            done = float(np.mean(t <= rng.choice(PASS_DURATIONS, size=len(t))))
            rec[(p, r, x)] = (float(np.median(t)), done)
            row += f"{np.median(t):12.0f} s {done:7.0%}"
        lines.append(f"    {NAMES[p]:34s}" + row)

    # how often does the handshake run? cost spread over the passes between two handshakes
    lines += ["", f"{MAIN}: share of contact time spent on key establishment, by how often the handshake runs "
                  f"({PASSES_PER_DAY} passes a day of {PASS_S:.0f} s; satellite radio energy per day in brackets):",
              f"    {'':34s}" + "".join(f"{name:>20s}" for name, _ in RENEW_EVERY)]
    for p in AUTHENTICATED:
        t_med = float(np.median(times[(MAIN, p)][np.isfinite(times[(MAIN, p)])]))
        e_med = float(np.median(energy_j(times[(MAIN, p)], sims[(MAIN, p)][1])))
        lines.append(f"    {NAMES[p]:34s}" + "".join(f"{t_med / (n * PASS_S):11.2%} ({e_med * PASSES_PER_DAY / n:5.1f} J)" for _, n in RENEW_EVERY))

    # sensitivity to frame loss
    lsweep = {(p, x): float(np.median(setup_times(logs[p], variant(uhf, up=dict(fer=x), down=dict(fer=x)), rng, SWEEP_RUNS)))
              for p in NAMES for x in SWEEP_FER}
    lines += ["", f"{MAIN}: median seconds by loss of a full frame:",
              "    " + " " * 34 + "".join(f"{x:>8.0%}" for x in SWEEP_FER)]
    for p in NAMES:
        lines.append(f"    {NAMES[p]:34s}" + "".join(f"{lsweep[(p, x)]:8.2f}" for x in SWEEP_FER))

    # sensitivity to the radio: turnaround time, and a full-duplex radio
    show = ("kem_pre", "e2e_first")
    lines += ["", f"{MAIN}: median seconds by radio turnaround time, and with a full-duplex radio:",
              "    " + " " * 34 + "".join(f"{x * 1e3:>7.0f}ms" for x in SWEEP_TURN) + "   full-duplex"]
    for p in show:
        row = [np.median(setup_times(logs[p], dict(uhf, turnaround=x), rng, SWEEP_RUNS)) for x in SWEEP_TURN]
        full = np.median(setup_times(logs[p], dict(uhf, duplex=True, turnaround=0.0), rng, SWEEP_RUNS))
        lines.append(f"    {NAMES[p]:34s}" + "".join(f"{v:9.2f}" for v in row) + f"{full:14.2f}")

    # the comparison in one table: the two designs, and the three situations of the certificate design
    lines += ["", f"The two designs side by side ({MAIN}; {SECOND} in brackets):"]
    for p, what in (("kem_pre", "every handshake (keys installed before launch)"),
                    ("e2e_routine", "certificates stored, status valid: handshake only"),
                    ("e2e_refresh", "revocation status expired: fresh OCSP + handshake"),
                    ("e2e_first", "first contact, new operator, or state lost: certificates + OCSP + handshake")):
        lines.append(f"    {NAMES[p]:28s} {what:76s} {total[p]:6,d} B  {med(p):5.1f} s ({med(p, SECOND):.1f} s)   "
                     f"{med(p) / med('kem_pre'):.2f}x Triple-KEM")
    first, later = med("e2e_first"), med("e2e_routine")
    lines += [f"E2EQSS on {MAIN} if certificates are stored after the first contact, mean seconds per handshake:",
              "    " + ", ".join(f"{n} handshake{'s' if n > 1 else ''} {(first + (n - 1) * later) / n:.1f} s" for n in (1, 2, 5, 20)),
              "Storage on the satellite for Triple-KEM's pre-installed operator keys: "
              + ", ".join(f"{n} operators {n * len(CLI_KEM_EK) / 1e3:,.0f} kB" for n in (10, 100, 1000))
              + f"; for E2EQSS: one authority key, {len(CA_PK) / 1e3:.1f} kB, plus {len(E_CLI_CERT) / 1e3:.1f} kB per stored certificate",
              "", "Numbers used in the text:"]
    stress = variant(ccsds, up=dict(fer=STRESS_FER), down=dict(fer=STRESS_FER))
    st = {p: setup_times(logs[p], stress, rng, SWEEP_RUNS) for p in ("kem_pre", "e2e_first")}
    lines.append(f"  {SECOND} stressed to {STRESS_FER:.0%} frame loss: Triple-KEM {np.median(st['kem_pre']):.1f} s "
                 f"({np.isfinite(st['kem_pre']).mean():.1%} completed); E2EQSS first contact {np.median(st['e2e_first']):.1f} s "
                 f"({np.isfinite(st['e2e_first']).mean():.1%} completed)")
    for l in LINKS:
        lines.append(f"  {l}: Triple-KEM {med('kem_pre', l):.1f} s; E2EQSS routine {med('e2e_routine', l):.1f} s "
                     f"({med('e2e_routine', l) / med('kem_pre', l):.2f}x), revocation refresh {med('e2e_refresh', l):.1f} s "
                     f"({med('e2e_refresh', l) / med('kem_pre', l):.1f}x), first contact {med('e2e_first', l):.1f} s "
                     f"({med('e2e_first', l) / med('kem_pre', l):.1f}x); symmetric key {med('psk', l):.1f} s")
    lines.append(f"  handshake alone: Triple-KEM {total['kem_pre']:,d} B, E2EQSS {total['e2e_routine']:,d} B "
                 f"({total['e2e_routine'] - total['kem_pre']:+,d} B)")
    lines.append(f"  certificates and revocation are {parts['e2e_first']['certificates and revocation'] / total['e2e_first']:.0%} "
                 f"of the bytes of an E2EQSS first contact; one certificate is {len(E_CLI_CERT):,d} B, one OCSP response {len(OCSP):,d} B")
    text = f"NIST security category {LEVEL}: {ALGS}, ECDH on {CURVE.name} in the E2EQSS handshake.\n" + "\n".join(lines)
    print(text)
    open(f"results_L{LEVEL}.txt", "w").write(text + "\n")

    order = list(NAMES)
    labels = [LABELS[p] for p in order]
    fer = uhf["up"]["fer"]

    # Figure 1: bytes by part, and time on the two links
    fig, ax = plt.subplots(1, 2, figsize=(15.5, 4.9))
    n = len(order); bottom = np.zeros(n)
    for part, col in zip(PARTS + ["framing"], [BLUE, ORANGE, YELLOW, AQUA, AXIS]):
        v = np.array([parts[p][part] for p in order], dtype=float)
        ax[0].bar(range(n), v, 0.62, bottom=bottom, color=col, label=part, edgecolor="white", linewidth=1.2); bottom += v
    for i, t in enumerate(bottom):
        ax[0].text(i, t + max(bottom) * 0.015, f"{int(t):,} B", ha="center", fontsize=9, color=INK)
    ax[0].set_xticks(range(n)); ax[0].set_xticklabels(labels, fontsize=8)
    ax[0].set_ylabel("bytes per handshake"); ax[0].set_title("Bytes: the handshakes are alike; certificates and revocation make the difference", fontsize=11)
    ax[0].yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax[0].legend(fontsize=8.5, frameon=False, loc="upper left"); style(ax[0])

    w = 0.38; top = 0
    for k, l in enumerate(LINKS):
        xs = np.arange(n) + (k - 0.5) * (w + 0.03)
        m = np.array([med(p, l) for p in order]); hi = np.array([p95(p, l) for p in order])
        hi = np.where(np.isfinite(hi), hi, m)
        ax[1].bar(xs, m, w, color=LINK_COL[l], label=l)
        ax[1].errorbar(xs, m, yerr=[np.zeros(n), hi - m], fmt="none", ecolor=INK2, lw=0.9)
        top = max(top, hi.max())
        for x, v, h in zip(xs, m, hi):
            ax[1].text(x, h + 0.35, f"{v:.1f}", ha="center", fontsize=8.5, color=INK)
    ax[1].legend(fontsize=8.5, frameon=False, loc="upper left")
    ax[1].set_xticks(range(n)); ax[1].set_xticklabels(labels, fontsize=8)
    ax[1].set_ylabel("time until both sides hold a confirmed key (s)")
    ax[1].set_title("Time on two low-rate command links", fontsize=11)
    ax[1].set_ylim(0, top * 1.15); style(ax[1])
    fig.text(0.5, -0.03, f"{ALGS} message sizes measured over TCP; X.509 certificates (CCSDS profile) and OCSP. "
             f"{MAIN}: {uhf['up']['rate'] / 1e3:g} kbit/s half-duplex, {fer:.0%} frame loss. {SECOND}: "
             f"{ccsds['up']['rate'] / 1e3:g} kbit/s up, {ccsds['down']['rate'] / 1e3:.0f} kbit/s down, {ccsds['up']['fer']:.2%} frame loss.\n"
             f"Bars: median of {RUNS:,} simulated runs, whisker = 95th percentile. Satellite processing: Cortex-M4 benchmarks. " + NOTE,
             ha="center", fontsize=8, color=INK2)
    plt.tight_layout(); plt.savefig(f"fig1_trust_model_L{LEVEL}.png", dpi=170, bbox_inches="tight"); plt.close()

    # Figure 2: the bit rate each trust model needs (UHF AX.25)
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    x = np.array(SWEEP_RATES) / 1e3
    for p in LINES:
        ax.plot(x, [sweep[(p, r)] for r in SWEEP_RATES], color=LINE_COL[p], lw=2, marker="o", ms=4.5,
                ls="--" if p == "psk" else "-", label=NAMES[p])
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.axhline(budget_s, color=INK2, lw=0.9, ls=(0, (4, 3)))
    ax.text(x[-1], budget_s * 1.12, f"{BUDGET:.0%} of a mean pass ({budget_s:.1f} s)", fontsize=8.5, color=INK2, ha="right")
    for p, off, ha in (("e2e_first", (6, 8), "left"), ("kem_pre", (-7, -15), "right")):
        ax.plot([need[p] / 1e3], [budget_s], marker="o", ms=9, mfc="white", mec=LINE_COL[p], mew=2, zorder=5)
        ax.annotate(f"{need[p] / 1e3:.0f} kbit/s", (need[p] / 1e3, budget_s), textcoords="offset points", xytext=off,
                    fontsize=8.5, color=INK, ha=ha)
    ax.set_xticks([1.2, 9.6, 100, 1000]); ax.set_xticklabels(["1.2", "9.6", "100", "1,000"])
    ax.set_xlabel("link bit rate (kbit/s)"); ax.set_ylabel("time until both sides hold a confirmed key (s)")
    ax.set_title(f"To fit the budget, an E2EQSS first contact needs {need['e2e_first'] / 1e3:.0f} kbit/s; "
                 f"Triple-KEM needs {need['kem_pre'] / 1e3:.0f}", fontsize=11)
    ax.grid(True, which="major", color=GRID, lw=0.8); ax.set_axisbelow(True)
    ax.legend(fontsize=8.5, frameon=False, loc="lower left"); style(ax)
    fig.text(0.5, -0.02, f"{MAIN}, half-duplex, {fer:.0%} loss of a full frame, {ALGS}; median of {SWEEP_RUNS} runs per point. "
             f"Mean pass: {ALT_KM:g} km orbit, {MIN_ELEV_DEG:g} deg minimum elevation. " + NOTE, ha="center", fontsize=8, color=INK2)
    plt.tight_layout(); plt.savefig(f"fig2_bitrate_L{LEVEL}.png", dpi=170, bbox_inches="tight"); plt.close()

    # Figure 3: sensitivity to frame loss (UHF AX.25)
    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    xs = np.array(SWEEP_FER) * 100
    for p in LINES:
        ys = [lsweep[(p, v)] for v in SWEEP_FER]
        ax.plot(xs, ys, color=LINE_COL[p], lw=2, marker="o", ms=4.5, ls="--" if p == "psk" else "-", label=NAMES[p])
        if p != "e2e_routine":                    # its end label would sit on top of the Triple-KEM one
            ax.text(xs[-1] + 0.4, ys[-1], f"{ys[-1]:.1f} s", fontsize=8.5, color=INK, va="center")
    ax.axhline(budget_s, color=INK2, lw=0.9, ls=(0, (4, 3)))
    ax.text(0.1, budget_s + 0.4, f"{BUDGET:.0%} of a mean pass", fontsize=8.5, color=INK2)
    ax.set_xlim(-0.5, 22.5); ax.set_ylim(0, None)
    ax.set_xlabel("loss of a full frame (%)"); ax.set_ylabel("time until both sides hold a confirmed key (s)")
    grow = lambda p: lsweep[(p, SWEEP_FER[-1])] / lsweep[(p, 0.0)]
    ax.set_title(f"At {SWEEP_FER[-1]:.0%} frame loss an E2EQSS first contact takes {grow('e2e_first'):.1f}x as long as on a clean link",
                 fontsize=11)
    ax.grid(True, axis="y", color=GRID, lw=0.8); ax.set_axisbelow(True)
    ax.legend(fontsize=8.5, frameon=False, loc="upper left"); style(ax)
    fig.text(0.5, -0.02, f"{MAIN}, {uhf['up']['rate'] / 1e3:g} kbit/s, half-duplex, go-back-N with reject; "
             f"median of {SWEEP_RUNS} simulated runs per point. " + NOTE, ha="center", fontsize=8, color=INK2)
    plt.tight_layout(); plt.savefig(f"fig3_loss_L{LEVEL}.png", dpi=170, bbox_inches="tight"); plt.close()
    # Figure 4: the bit rate needed against the budget (UHF AX.25)
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    ax.axvspan(*REF_WINDOW_S, color=GRID, lw=0)
    tr = ax.get_xaxis_transform()
    ax.text(np.sqrt(REF_WINDOW_S[0] * REF_WINDOW_S[1]), 0.98, "10-15 s window\nused in one\npublished study", fontsize=8, color=INK2, ha="center", va="top", transform=tr)
    ax.axvline(budget_s, color=INK2, lw=0.9, ls=(0, (4, 3)))
    ax.text(budget_s * 1.04, 0.98, f"{BUDGET:.0%} of a\nmean pass", fontsize=8, color=INK2, ha="left", va="top", transform=tr)
    for p in LINES:
        ys = [bneed[(p, b)] / 1e3 if np.isfinite(bneed[(p, b)]) else np.nan for b in BUDGETS_S]
        ax.plot(BUDGETS_S, ys, color=LINE_COL[p], lw=2, marker="o", ms=4.5, ls="--" if p == "psk" else "-", label=NAMES[p])
    ax.axhline(uhf["up"]["rate"] / 1e3, color=INK2, lw=0.9, ls=(0, (1, 2)))
    ax.text(BUDGETS_S[0], uhf["up"]["rate"] / 1e3 * 1.1, f"{uhf['up']['rate'] / 1e3:g} kbit/s link", fontsize=8.5, color=INK2, ha="left")
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_ylim(1.2, None)
    ax.set_xticks([1, 2, 3.5, 5, 10, 15, 30]); ax.set_xticklabels(["1", "2", "3.5", "5", "10", "15", "30"]); ax.minorticks_off()
    ax.set_yticks([2, 5, 10, 20, 50, 100, 200, 500]); ax.set_yticklabels(["2", "5", "10", "20", "50", "100", "200", "500"])
    ax.set_xlabel("budget for key establishment (s)"); ax.set_ylabel("bit rate needed (kbit/s)")
    ax.set_title(f"An E2EQSS first contact needs {min(ratios):.0f} to {max(ratios):.0f} times the bit rate of Triple-KEM", fontsize=11)
    ax.grid(True, which="major", color=GRID, lw=0.8); ax.set_axisbelow(True)
    ax.legend(fontsize=8.5, frameon=False, loc="lower left"); style(ax)
    fig.text(0.5, -0.02, f"{MAIN}, half-duplex, {fer:.0%} loss of a full frame, {ALGS}; from the medians of the bit-rate sweep. " + NOTE,
             ha="center", fontsize=8, color=INK2)
    plt.tight_layout(); plt.savefig(f"fig4_budget_L{LEVEL}.png", dpi=170, bbox_inches="tight"); plt.close()

    # Figure 5: the two designs side by side, on both links
    four = ["kem_pre", "e2e_routine", "e2e_refresh", "e2e_first"]
    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    w = 0.38; top = 0
    for k, l in enumerate(LINKS):
        xs = np.arange(len(four)) + (k - 0.5) * (w + 0.03)
        m = np.array([med(p, l) for p in four])
        ax.bar(xs, m, w, color=LINK_COL[l], label=l)
        top = max(top, m.max())
        for x, v, p in zip(xs, m, four):
            ax.text(x, v + top * 0.015, f"{v:.1f} s", ha="center", fontsize=9, color=INK)
    ax.set_xticks(range(len(four))); ax.set_xticklabels([LABELS[p].replace("\n", " ", 1) if p in E2EQSS else LABELS[p] + "\nevery handshake" for p in four], fontsize=9)
    ax.set_ylabel("time until both sides hold a confirmed key (s)"); ax.set_ylim(0, top * 1.12)
    ax.set_title(f"Routine: E2EQSS {med('e2e_routine') / med('kem_pre'):.2f}x Triple-KEM. First contact: {med('e2e_first') / med('kem_pre'):.1f}x", fontsize=11)
    ax.grid(True, axis="y", color=GRID, lw=0.8); ax.set_axisbelow(True)
    ax.legend(fontsize=8.5, frameon=False, loc="upper left"); style(ax)
    fig.text(0.5, -0.02, f"{ALGS}; median of {RUNS:,} simulated runs. E2EQSS routine assumes the certificate is stored on board. " + NOTE,
             ha="center", fontsize=8, color=INK2)
    plt.tight_layout(); plt.savefig(f"fig5_two_designs_L{LEVEL}.png", dpi=170, bbox_inches="tight"); plt.close()

    # Figure 6: recovery on a degraded link: does the handshake finish within the pass?
    r0 = RECOVERY[0][0]
    cases = [(r, x) for r, x in RECOVERY if r == r0]
    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    w = 0.38
    for k, ((r, x), col) in enumerate(zip(cases, [AQUA, ORANGE])):
        xs = np.arange(len(four)) + (k - 0.5) * (w + 0.03)
        share = np.array([rec[(p, r, x)][1] * 100 for p in four])
        ax.bar(xs, share, w, color=col, label=f"{x:.0%} frame loss")
        for xx, v, p in zip(xs, share, four):
            ax.text(xx, v + 1.5, f"{v:.0f}%\n{rec[(p, r, x)][0]:.0f} s", ha="center", fontsize=8.5, color=INK)
    ax.set_xticks(range(len(four))); ax.set_xticklabels([LABELS[p] for p in four], fontsize=9)
    ax.set_ylabel("handshakes that finish within the pass (%)"); ax.set_ylim(0, 138); ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_title(f"Recovery at {r0 / 1e3:g} kbit/s: an E2EQSS first contact may not finish within one pass", fontsize=11)
    ax.grid(True, axis="y", color=GRID, lw=0.8); ax.set_axisbelow(True)
    ax.legend(fontsize=8.5, frameon=False, loc="upper right", ncol=2); style(ax)
    fig.text(0.5, -0.02, f"{MAIN}, {ALGS}; the handshake starts when the pass begins; pass lengths from the mission analysis "
             f"({PASS_DURATIONS.min():.0f} to {PASS_MAX_S:.0f} s). Labels: share finished, median time. " + NOTE, ha="center", fontsize=8, color=INK2)
    plt.tight_layout(); plt.savefig(f"fig6_recovery_L{LEVEL}.png", dpi=170, bbox_inches="tight"); plt.close()
    print(f"\nsaved results_L{LEVEL}.txt and six figures with the suffix _L{LEVEL}.png")


if __name__ == "__main__":
    main()
