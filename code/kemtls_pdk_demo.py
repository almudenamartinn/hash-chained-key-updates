"""kemtls_pdk_demo.py -- a KEMTLS-PDK-STYLE handshake with the hash-chained key update, client and server
over real TCP.

It reproduces the message flow of KEMTLS with a pre-distributed server key (Schwabe-Stebila-Wiggers)
with its own key schedule and framing; it is NOT the TLS 1.3 handshake of that paper, and the published
KEMTLS-PDK proofs do not cover this modified handshake.

Domain: industrial control. The device is a remote terminal unit (RTU) installed in the field; at
installation it receives the control centre's KEM public key and the head of the control centre's
chain. The RTU is the client and starts every session (KEMTLS with a pre-distributed server key,
Schwabe-Stebila-Wiggers); the control centre is the server and owns the chain.

This file puts the whole update of the paper inside it, with the rules of the Tamarin models
generic/kemtls_pdk_chain*.spthy:

  flights (plain session)   F1 C->S  key id (2 B) || encaps(k1, stored server key) || ephemeral pk
                            F2 S->C  encaps(k2, ephemeral pk) || AEAD_hk(0 || server finished)
                            F3 C->S  client finished
  flights (update)          F1 as above
                            F2 S->C  encaps(k2, ephemeral pk) || AEAD_hk(1 || opening of the chain)
                            F3 C->S  encaps(k3, NEXT server key)        (only the chain's owner can go on)
                            F4 S->C  server confirmation under kc(k1, k2, k3)
  rules   the client checks the opening against its stored commitment (keychain.Verifier.check),
          installs only on F4 (two-step rule), and on a timeout keeps its key and commitment;
          the server moves along its chain only on an OPERATOR decision (kemtls_pdk_chain_fixed),
          one decision per switch, and keeps answering a client that is behind with an opening from
          the client's key to the current one (one link: the verified resend rule; several links: the
          skip of keychain.py, tested here, not verified in Tamarin); a client more than MAX_BEHIND
          links behind is refused for good and needs re-provisioning (emergency root);
          a skip over a leaked key revokes it; the context string binds the chain to one deployment.

Measured for three suites (classical X25519, hybrid ML-KEM-768 + X25519, ML-KEM-768 alone):
bytes per flight, time to an established session on loopback TCP, and peak Python heap of each side
(tracemalloc, client and server in different processes so that each is measured alone).

Usage: python3 kemtls_pdk_demo.py            (all tests and measurements; writes kemtls_pdk_results.json)
"""
import os, sys, json, time, socket, struct, hashlib, hmac, threading, tracemalloc, statistics
import multiprocessing as mp

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "section4"))
import keychain as K                                            # the chain, exactly as in the paper
from kyber_py.ml_kem import ML_KEM_768
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
CTX = b"control-centre-A/rtu-fleet-1"                          # deployment identifier (limit 6)
HL = K.HL
N_LINKS, MAX_SKIP, MAX_BEHIND = 16, 4, 4


# ------------------------------------------------------------------ KEMs (derive = key from a seed)
class X25519KEM:
    name, pk_len, ct_len = "classical X25519", 32, 32

    @staticmethod
    def _pair(sk):
        return sk.public_key().public_bytes(**RAW), sk

    @classmethod
    def derive(cls, seed, i):
        return cls._pair(X25519PrivateKey.from_private_bytes(hashlib.sha512(b"x" + seed + i.to_bytes(4, "big")).digest()[:32]))

    @classmethod
    def keygen(cls):
        return cls._pair(X25519PrivateKey.generate())

    @staticmethod
    def encaps(pk):
        e = X25519PrivateKey.generate()
        ct = e.public_key().public_bytes(**RAW)
        return hashlib.sha384(e.exchange(X25519PublicKey.from_public_bytes(pk)) + ct + pk).digest(), ct

    @staticmethod
    def decaps(sk, ct):
        pk = sk.public_key().public_bytes(**RAW)
        return hashlib.sha384(sk.exchange(X25519PublicKey.from_public_bytes(ct)) + ct + pk).digest()


class MLKEMKEM:
    name, pk_len, ct_len = "ML-KEM-768", 1184, 1088

    @staticmethod
    def derive(seed, i):
        return ML_KEM_768.key_derive(hashlib.sha512(b"m" + seed + i.to_bytes(4, "big")).digest())

    @staticmethod
    def keygen():
        return ML_KEM_768.keygen()

    @staticmethod
    def encaps(pk):
        return ML_KEM_768.encaps(pk)

    @staticmethod
    def decaps(sk, ct):
        return ML_KEM_768.decaps(sk, ct)


class HybridKEM:
    name, pk_len, ct_len = "hybrid ML-KEM-768 + X25519", 1184 + 32, 1088 + 32

    @staticmethod
    def derive(seed, i):
        ek, dk = MLKEMKEM.derive(seed, i)
        xpk, xsk = X25519KEM.derive(seed, i)
        return ek + xpk, (dk, xsk)

    @staticmethod
    def keygen():
        ek, dk = MLKEMKEM.keygen()
        xpk, xsk = X25519KEM.keygen()
        return ek + xpk, (dk, xsk)

    @staticmethod
    def encaps(pk):
        k1, c1 = MLKEMKEM.encaps(pk[:-32])
        k2, c2 = X25519KEM.encaps(pk[-32:])
        return k1 + k2, c1 + c2

    @staticmethod
    def decaps(sk, ct):
        return MLKEMKEM.decaps(sk[0], ct[:-32]) + X25519KEM.decaps(sk[1], ct[-32:])


SUITES = {"classical": X25519KEM, "hybrid": HybridKEM, "pq": MLKEMKEM}


# ------------------------------------------------------------------ key schedule (HKDF-SHA-384)
def kdf(ikm, th, label, n=48):
    prk = hmac.new(th, ikm, hashlib.sha384).digest()
    return hmac.new(prk, label + b"\x01", hashlib.sha384).digest()[:n]


def mac(k, label, th):
    return hmac.new(k, label + th, hashlib.sha384).digest()


def H(b):
    return hashlib.sha384(b).digest()


class Wire:
    """length-prefixed messages on a TCP socket; counts the protocol bytes (without the 4-byte prefix)"""

    def __init__(self, sock):
        self.s, self.sent, self.recvd, self.flights = sock, 0, 0, []

    def send(self, b):
        self.sent += len(b); self.flights.append(len(b))
        self.s.sendall(struct.pack(">I", len(b)) + b)

    def recv(self):
        hdr = self.s.recv(4, socket.MSG_WAITALL)
        if len(hdr) < 4:
            raise ConnectionError("peer closed")
        n = struct.unpack(">I", hdr)[0]
        b = self.s.recv(n, socket.MSG_WAITALL)
        if len(b) < n:
            raise ConnectionError("peer closed")
        self.recvd += n; self.flights.append(n)
        return b


class Refused(Exception):
    pass


# ------------------------------------------------------------------ the control centre (server)
class ControlCentre:
    """Owns the chain. secret(j) re-derives any key from the seed of its epoch; nothing else is stored."""

    def __init__(self, kem, seeds, n=N_LINKS):
        self.kem = kem
        derive = lambda fam, seed, i: kem.derive(seed, i)
        self.chain = K.Chain(n, derive, seeds, families=1, ctx=CTX)
        self.launch = kem.derive(b"launch" + seeds[0], 0)
        self.cur, self.decisions = 0, []                       # current link, operator decisions (targets)
        self.drop_next_f4 = False                              # test hook: lose the next confirmation
        self.switches = 0

    def pk(self, j):
        return self.launch[0] if j == 0 else self.chain.pk[0][j]

    def secret(self, j):
        return self.launch[1] if j == 0 else self.chain.secret(j)

    def rotate(self, to=None):
        """operator decision: rotate once, to `to` (skipping, i.e. revoking, the links in between)"""
        last = self.decisions[-1] if self.decisions else self.cur
        self.decisions.append(to or last + 1)

    def session(self, conn):
        w, kem = Wire(conn), self.kem
        f1 = w.recv()
        kid = int.from_bytes(f1[:2], "big")
        if not (self.cur - MAX_BEHIND <= kid <= self.cur):
            raise Refused(f"key id {kid} not served (current {self.cur})")
        ct_s, pk_e = f1[2:2 + kem.ct_len], f1[2 + kem.ct_len:]
        k1 = kem.decaps(self.secret(kid), ct_s)
        k2, ct_e = kem.encaps(pk_e)
        th1 = H(f1 + ct_e)
        hk = kdf(k1 + k2, th1, b"hs", 32)
        if kid < self.cur:                                     # client behind: open from its key to ours
            target, switch, body = self.cur, False, self.chain.opening(kid, self.cur)
        elif self.decisions:                                   # one operator decision per switch
            target, switch = self.decisions.pop(0), True       # spent even if the switch times out (as S_1)
            body = self.chain.opening(self.cur, target)
        else:
            target, switch, body = None, False, None
        if body is None:
            fin = kdf(k1 + k2, th1, b"fin")
            w.send(ct_e + AESGCM(hk).encrypt(bytes(12), b"\x00" + mac(fin, b"srv", th1), th1))
            f3 = w.recv()
            if not hmac.compare_digest(f3, mac(fin, b"cli", th1)):
                raise Refused("client finished")
            return kdf(k1 + k2, th1, b"app"), w
        f2 = ct_e + AESGCM(hk).encrypt(bytes(12), b"\x01" + body, th1)
        w.send(f2)
        f3 = w.recv()                                          # encaps to the NEXT key
        k3 = kem.decaps(self.secret(target), f3)
        th2 = H(f1 + f2 + f3)
        kc = kdf(k1 + k2 + k3, th2, b"confirm")
        if switch:
            self.cur = target; self.switches += 1
        if self.drop_next_f4:
            self.drop_next_f4 = False
            return None, w
        w.send(mac(kc, b"srv", th2))
        return kdf(k1 + k2 + k3, th2, b"app"), w


# ------------------------------------------------------------------ the RTU (client)
class RTU:
    """Stores: key id (2 B), the server key, one commitment (48 B). Nothing else persists."""

    def __init__(self, kem, pk0, head, kid=0):
        self.kem, self.kid, self.pk = kem, kid, pk0
        self.v = K.Verifier(head, [kem.pk_len], ctx=CTX, max_skip=MAX_SKIP)
        self.installed = []

    def persistent_bytes(self):
        return 2 + len(self.pk) + len(self.v.C)

    def session(self, sock, timeout=2.0):
        w, kem = Wire(sock), self.kem
        sock.settimeout(timeout)
        self.v.new_pass()
        pk_e, sk_e = kem.keygen()
        k1, ct_s = kem.encaps(self.pk)
        f1 = self.kid.to_bytes(2, "big") + ct_s + pk_e
        w.send(f1)
        f2 = w.recv()
        ct_e = f2[:kem.ct_len]
        k2 = kem.decaps(sk_e, ct_e)
        th1 = H(f1 + ct_e)
        hk = kdf(k1 + k2, th1, b"hs", 32)
        try:
            inner = AESGCM(hk).decrypt(bytes(12), f2[kem.ct_len:], th1)
        except Exception:
            raise Refused("server could not decapsulate under the stored key")
        if inner[0] == 0:
            fin = kdf(k1 + k2, th1, b"fin")
            if not hmac.compare_digest(inner[1:], mac(fin, b"srv", th1)):
                raise Refused("server finished")
            w.send(mac(fin, b"cli", th1))
            return kdf(k1 + k2, th1, b"app"), w
        try:
            _, pk_n, skipped = self.v.check(inner[1:])         # opens the stored commitment, or refuses
        except K.Refused as e:
            raise Refused(f"update refused: {e}")
        k3, f3 = kem.encaps(pk_n)
        w.send(f3)
        th2 = H(f1 + f2 + f3)
        kc = kdf(k1 + k2 + k3, th2, b"confirm")
        try:
            f4 = w.recv()
        except (socket.timeout, ConnectionError):
            self.v.abort()                                     # timeout: keep key and commitment
            raise Refused("no confirmation: update kept pending, old key kept")
        if not hmac.compare_digest(f4, mac(kc, b"srv", th2)):
            self.v.abort()
            raise Refused("bad confirmation")
        self.v.install()                                       # install only after F4
        self.kid += skipped + 1; self.pk = pk_n; self.installed.append(self.kid)
        return kdf(k1 + k2 + k3, th2, b"app"), w


# ------------------------------------------------------------------ an attacker playing the server
class ThiefServer:
    """Holds stolen secret key(s) of the control centre and the public keys it saw. It can answer a
    plain session under a stolen key, or offer its OWN key as an update."""

    def __init__(self, kem, stolen):                            # stolen: {key id: (pk, sk)}
        self.kem, self.stolen = kem, stolen

    def session(self, conn, inject_own_key=False):
        w, kem = Wire(conn), self.kem
        f1 = w.recv()
        kid = int.from_bytes(f1[:2], "big")
        ct_s, pk_e = f1[2:2 + kem.ct_len], f1[2 + kem.ct_len:]
        sk = self.stolen.get(kid, (None, kem.keygen()[1]))[1]  # without the right key: a guess
        k1 = kem.decaps(sk, ct_s)
        k2, ct_e = kem.encaps(pk_e)
        th1 = H(f1 + ct_e)
        hk = kdf(k1 + k2, th1, b"hs", 32)
        if inject_own_key:
            own_pk, _ = kem.keygen()
            body = own_pk + os.urandom(HL)                      # its key and a commitment of its own
            w.send(ct_e + AESGCM(hk).encrypt(bytes(12), b"\x01" + body, th1))
        else:
            fin = kdf(k1 + k2, th1, b"fin")
            w.send(ct_e + AESGCM(hk).encrypt(bytes(12), b"\x00" + mac(fin, b"srv", th1), th1))
        try:
            w.recv()
        except Exception:
            pass
        return w


# ------------------------------------------------------------------ one TCP session between two objects
def tcp(server_obj, client_obj, **kw):
    lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
    res = {}

    def srv():
        conn, _ = lst.accept()
        try:
            res["server"] = server_obj.session(conn, **kw)
        except Exception as e:
            res["server"] = e
        finally:
            conn.close()

    th = threading.Thread(target=srv); th.start()
    c = socket.create_connection(lst.getsockname())
    try:
        res["client"] = client_obj.session(c)
    except Exception as e:
        res["client"] = e
    finally:
        c.close(); th.join(); lst.close()
    return res


def ok(res):
    """True if both sides hold the same session key"""
    s, c = res.get("server"), res.get("client")
    return (isinstance(s, tuple) and isinstance(c, tuple) and s[0] is not None and s[0] == c[0])


# ------------------------------------------------------------------ functional and attack tests
def tests(kem):
    seeds = [os.urandom(32) for _ in range(2)]
    cc = ControlCentre(kem, seeds)
    rtu = RTU(kem, cc.pk(0), cc.chain.head())
    out = []

    def check(name, cond, detail=""):
        out.append((name, bool(cond), detail)); assert cond, name

    check("1 plain session under the installation key", ok(tcp(cc, rtu)) and rtu.kid == 0)
    stolen0 = {0: (cc.pk(0), cc.secret(0))}
    r = tcp(ThiefServer(kem, stolen0), rtu)
    check("2 BEFORE rotation the thief of key 0 is accepted (the theft; expected)",
          isinstance(r["client"], tuple), "same as Tamarin trace thief_of_current_key_opens_session")
    r = tcp(ThiefServer(kem, stolen0), rtu, inject_own_key=True)
    check("3 thief of the current key offers its own key: refused", isinstance(r["client"], Refused) and rtu.kid == 0,
          str(r["client"]))
    s0 = cc.cur
    tcp(cc, RTU(kem, cc.pk(0), cc.chain.head()))               # an outsider's session, no operator decision
    check("4 without an operator decision a session never moves the server", cc.cur == s0)
    cc.rotate()
    check("5 operator rotates: update installed, RTU on key 1", ok(tcp(cc, rtu)) and rtu.kid == 1 and cc.cur == 1)
    r = tcp(ThiefServer(kem, stolen0), rtu)
    check("6 AFTER rotation the thief of key 0 is evicted", isinstance(r["client"], Refused), str(r["client"]))
    cc.rotate(); cc.drop_next_f4 = True
    r = tcp(cc, rtu)
    check("7 confirmation lost: RTU times out and keeps key 1; server already on 2",
          isinstance(r["client"], Refused) and rtu.kid == 1 and cc.cur == 2, str(r["client"]))
    check("8 next session: resend brings the RTU to key 2", ok(tcp(cc, rtu)) and rtu.kid == 2)
    cc.rotate(); cc.rotate()                                   # two decisions while the RTU is offline ...
    for _ in range(2):                                         # ... spent by an outsider
        tcp(cc, RTU(kem, cc.pk(cc.cur), cc.chain.C[cc.cur + 1], kid=cc.cur))
    check("9 an outsider spends two operator decisions: server moves exactly two links, no more",
          cc.cur == 4 and cc.switches == 4)
    cc.rotate()
    tcp(cc, RTU(kem, cc.pk(cc.cur), cc.chain.C[cc.cur + 1], kid=cc.cur))
    check("9b ... one more decision, one more link (decisions bound the advance)", cc.cur == 5)
    r = tcp(cc, rtu)
    check("10 RTU three links behind: one opening with skip brings it to the current key (tested, not in Tamarin)",
          ok(r) and rtu.kid == 5, f"installed {rtu.installed}")
    leaked = {7: (cc.pk(7), cc.secret(7))}                     # key 7 leaks before it is ever used
    cc.rotate(to=8)                                            # revoke it: skip from 5 over 6 and 7 to 8
    check("11 revocation: operator skips leaked key 7, RTU installs 8", ok(tcp(cc, rtu)) and rtu.kid == 8)
    r = tcp(ThiefServer(kem, leaked), rtu)
    check("12 thief of the revoked key 7 is refused", isinstance(r["client"], Refused))
    other = RTU(kem, cc.pk(0), K.Chain(N_LINKS, lambda f, s, i: kem.derive(s, i), seeds, ctx=b"other-deployment").head())
    cc2 = ControlCentre(kem, seeds); cc2.rotate()
    r = tcp(cc2, other)
    check("13 an opening from another deployment's chain does not open the stored commitment", isinstance(r["client"], Refused))
    late = RTU(kem, cc.pk(cc.cur - MAX_BEHIND - 1), cc.chain.C[cc.cur - MAX_BEHIND], kid=cc.cur - MAX_BEHIND - 1)
    r = tcp(cc, late)
    check(f"14 a client more than {MAX_BEHIND} links behind is refused for good: it needs re-provisioning",
          isinstance(r["server"], Refused) and late.kid == cc.cur - MAX_BEHIND - 1, str(r["server"]))
    return out


# ------------------------------------------------------------------ measurement (client and server in two processes)
def _server_proc(suite, seeds, port_q, res_q, plan, trace):
    kem = SUITES[suite]
    cc = ControlCentre(kem, seeds)
    lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
    port_q.put((lst.getsockname()[1], cc.pk(0), cc.chain.head()))
    if trace:
        tracemalloc.start()
    peaks = []
    for kind in plan:
        if kind == "update":
            cc.rotate()
        conn, _ = lst.accept()
        if trace:
            tracemalloc.reset_peak(); base = tracemalloc.get_traced_memory()[0]
        cc.session(conn)
        peaks.append(tracemalloc.get_traced_memory()[1] - base if trace else 0)
        conn.close()
    res_q.put(peaks)


def _run(suite, runs, trace):
    """one series of plain/update sessions; with trace=False nothing is traced (timing run)"""
    kem = SUITES[suite]
    seeds = [os.urandom(32) for _ in range(2)]
    plan = ["plain", "update"] * runs
    ctx = mp.get_context("spawn")
    port_q, res_q = ctx.Queue(), ctx.Queue()
    p = ctx.Process(target=_server_proc, args=(suite, seeds, port_q, res_q, plan, trace)); p.start()
    port, pk0, head = port_q.get()
    rtu = RTU(kem, pk0, head)
    if trace:
        tracemalloc.start()
    rows = {"plain": [], "update": []}
    for kind in plan:
        s = socket.create_connection(("127.0.0.1", port))
        if trace:
            tracemalloc.reset_peak(); base = tracemalloc.get_traced_memory()[0]
        t0 = time.perf_counter()
        key, w = rtu.session(s, timeout=30)
        dt = time.perf_counter() - t0
        rows[kind].append(dict(ms=dt * 1e3, mem=(tracemalloc.get_traced_memory()[1] - base) if trace else 0,
                               flights=list(w.flights), total=w.sent + w.recvd))
        s.close()
    if trace:
        tracemalloc.stop()
    speaks = res_q.get(); p.join()
    return plan, rows, speaks, rtu


def measure(suite, runs=10):
    plan, rows, _, rtu = _run(suite, runs, trace=False)                # timing, untraced
    _, mrows, speaks, _ = _run(suite, runs, trace=True)                # memory
    out = {}
    for kind in ("plain", "update"):
        r = rows[kind]
        out[kind] = dict(flights=r[0]["flights"], total_bytes=r[0]["total"],
                         ms_median=statistics.median(x["ms"] for x in r),
                         client_peak_kB=statistics.median(x["mem"] for x in mrows[kind]) / 1e3,
                         server_peak_kB=statistics.median(speaks[i] for i, k in enumerate(plan) if k == kind) / 1e3)
    out["rtu_persistent_bytes"] = rtu.persistent_bytes()
    out["rtu_installed_links"] = rtu.kid
    return out


if __name__ == "__main__":
    print("=== KEMTLS-PDK-style handshake. Functional and attack tests over TCP (hybrid ML-KEM-768 + X25519) ===")
    T = tests(HybridKEM)
    for name, passed, detail in T:
        print(f"  [{'ok' if passed else 'FAIL'}] {name}" + (f"   ({detail})" if detail else ""))
    print("\n=== Same tests, classical and ML-KEM-only suites ===")
    for s in ("classical", "pq"):
        print(f"  {SUITES[s].name}: {sum(p for _, p, _ in tests(SUITES[s]))}/{len(T)} passed")

    print("\n=== Measurement: client (RTU) and server in separate processes, loopback TCP, 10 runs each (timing untraced; memory in a second, traced run) ===")
    M = {s: measure(s) for s in SUITES}
    hdr = f"{'suite':28s} {'session':7s} {'flights (B)':28s} {'total B':>8s} {'ms':>8s} {'RTU heap kB':>12s} {'server heap kB':>15s}"
    print(hdr); print("-" * len(hdr))
    for s, m in M.items():
        for kind in ("plain", "update"):
            r = m[kind]
            print(f"{SUITES[s].name:28s} {kind:7s} {str(r['flights']):28s} {r['total_bytes']:8,d} {r['ms_median']:8.1f} "
                  f"{r['client_peak_kB']:12.1f} {r['server_peak_kB']:15.1f}")
    for s, m in M.items():
        print(f"RTU persistent state, {SUITES[s].name}: {m['rtu_persistent_bytes']:,} B "
              f"(key id 2 + server key + commitment 48)")
    print("\nNotes: times include pure-Python ML-KEM (kyber_py) on both ends of a loopback socket, so they"
          "\nrank the suites but are not device times. Heap peaks are Python allocations (tracemalloc) for one"
          "\nsession, relative to the start of the session; they include Python object overhead.")
    json.dump(dict(tests=[dict(name=n, passed=p, detail=d) for n, p, d in T], measurements=M),
              open(os.path.join(HERE, "kemtls_pdk_results.json"), "w"), indent=1)
