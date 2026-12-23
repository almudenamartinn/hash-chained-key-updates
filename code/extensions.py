"""extensions.py -- every case of section 4, run as a real handshake and replayed on the slow links.

The chain logic is keychain.py (skip, two families, epochs, identifier, rotation limit, emergency
root); the handshake is the Triple-KEM model of pq_satlink.py with the key of each role pluggable,
so that one or all three KEM keys can move to a second family.

  handshake                      Triple-KEM, no update (must equal pq_satlink's kem_pre: 4,682 B)
  routine update                 chained update, link = H(ctx || H(pk) || C_next)
  skip k                         the same update jumping over k links (48 B each)
  two families on board          each link commits to an ML-KEM and an HQC key; update stays on ML-KEM
  switch to HQC                  the update that installs the HQC key of the next link
  after the switch               handshakes with the ground's key on HQC, and with all three keys on HQC
  re-provisioning                a new key + the head of a new chain, signed by the emergency root whose
                                 digest is on board (LMS, RFC 8554, run for real; ML-DSA-65 for comparison)

HQC is SIZE ONLY: there is no HQC library here, so a stand-in with the key and ciphertext lengths of
HQC-3 (4,514 / 8,978 B; older specifications say 4,522 B for the key) plays its part, in the same
hybrid with X25519 as ML-KEM. It has no security, and no HQC processing time is charged to the
satellite. LMS verification on board is not charged either (no Cortex-M4 figure at hand); both are
small next to the air time of these messages.
Run with: PQ_SATLINK_LEVEL=3 python extensions.py     (writes extensions_rows.json)
"""
import os, sys, json, socket, threading, hashlib
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "n_updates", "cost"))
import pq_satlink as P
import chained as CH
import mission_analysis as ma
import keychain as K
import lms
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

HQC_PK, HQC_CT = 4514, 8978                    # HQC-3 public key and ciphertext, bytes
SWEEP_UHF = [1200, 2400, 4800, 9600]           # UHF bit rates of the sweep, bit/s
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


class MLKEM:
    """hybrid ML-KEM + X25519, exactly as in pq_satlink.py (run for real)"""
    name = P.SUITE["kem_name"] + " + X25519"
    pk_len, ct_len = len(P.SRV_KEM_EK), P.HK_CT
    keygen, encaps, decaps = staticmethod(P.hk_keygen), staticmethod(P.hk_encaps), staticmethod(P.hk_decaps)
    derive = staticmethod(CH.derive_key)


class HQC:
    """SIZE-ONLY stand-in for hybrid HQC-3 + X25519: right lengths, no security"""
    name = "HQC-3 + X25519 (size only)"
    pk_len, ct_len = HQC_PK + 32, HQC_CT + 32

    @staticmethod
    def _pair(body, x):
        return body + x.public_key().public_bytes(**RAW), (body, x)

    @classmethod
    def derive(cls, seed, i):
        s = hashlib.sha512(b"hqc" + seed + i.to_bytes(4, "big")).digest()
        return cls._pair(hashlib.shake_256(s).digest(HQC_PK), X25519PrivateKey.from_private_bytes(s[:32]))

    @classmethod
    def keygen(cls):
        P.spend("dh_keygen")
        return cls._pair(os.urandom(HQC_PK), X25519PrivateKey.generate())

    @staticmethod
    def _k(body, m):
        return hashlib.sha3_256(m + hashlib.sha3_256(body).digest()).digest()

    @classmethod
    def encaps(cls, pub):
        m = os.urandom(32)
        xsk, xpk = P.x25519()
        return cls._k(pub[:-32], m) + P.dh(xsk, pub[-32:]), m + hashlib.shake_256(m).digest(HQC_CT - 32) + xpk

    @classmethod
    def decaps(cls, priv, ct):
        body, x = priv
        return cls._k(body, ct[:32]) + P.dh(x, ct[-32:])


FAMS = [MLKEM, HQC]
derive = lambda family, seed, i: FAMS[family].derive(seed, i)
NOISE = b"pq-satlink Triple-KEM model with committed key updates, AES-256-GCM, SHA-256"


def run(kem_e, kem_sat, sat_pk, sat_dk, mc_kem, mc_pk, mc_dk, up=b"", on_board=None, installed=None,
        down=b"", on_ground=None):
    """One handshake. (mc_kem, mc_pk, mc_dk): the ground key that must answer. Without an update the
    satellite has it stored; with an update (`up`), on_board(up) is the satellite's check and returns
    the (kem, public key) it will encapsulate to, and installed() commits it after the confirmation.
    `down` is the satellite's own update, checked by on_ground."""

    def client(w):
        st = P.Noise(NOISE, b""); st.mix_hash(sat_pk); st.mix_key(P.NO_PSK)
        pk_e, sk_e = kem_e.keygen()
        ss_sat, c_sat = kem_sat.encaps(sat_pk)
        p1 = st.enc(c_sat); st.mix_key(ss_sat)
        p1 += st.enc(P.KEY_ID + pk_e + up)
        st.mix_hash(up or mc_pk)
        w.send([p1], {"key exchange": len(pk_e), "authentication": len(c_sat) + 32 + len(P.KEY_ID),
                      "long-term key update": len(up)})
        (p2,) = w.recv()
        n1, n2 = kem_e.ct_len + 16, mc_kem.ct_len + 16
        st.mix_key(kem_e.decaps(sk_e, st.dec(p2[:n1])))
        st.mix_key(mc_kem.decaps(mc_dk, st.dec(p2[n1:n1 + n2])))
        if p2[n1 + n2:]:
            on_ground(st.dec(p2[n1 + n2:]))
        w.send([st.enc(b"")], {"authentication": 16})
        return st.split()

    def server(w):
        (p1,) = w.recv()
        st = P.Noise(NOISE, b""); st.mix_hash(sat_pk); st.mix_key(P.NO_PSK)
        n = kem_sat.ct_len + 16
        st.mix_key(kem_sat.decaps(sat_dk, st.dec(p1[:n])))
        body = st.dec(p1[n:])[2:]                           # drop the key id
        pk_e, shown = body[:kem_e.pk_len], body[kem_e.pk_len:]
        kem, pk = on_board(shown) if shown else (mc_kem, mc_pk)
        st.mix_hash(shown or pk)
        ss_e, c_e = kem_e.encaps(pk_e)
        p2 = st.enc(c_e); st.mix_key(ss_e)
        ss_mc, c_mc = kem.encaps(pk)                        # only the holder of that key's secret can go on
        p2 += st.enc(c_mc); st.mix_key(ss_mc)
        box = st.enc(down) if down else b""
        w.send([p2 + box], {"key exchange": len(c_e), "authentication": len(c_mc) + 32,
                            "long-term key update": len(box)})
        (confirm,) = w.recv()
        st.dec(confirm)
        if shown and installed:
            installed()                                     # install only after the key confirmation
        return st.split()

    lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
    log, res = P.Log(), {}

    def srv():
        P._role.flight, P._role.ms = True, 0.0
        conn, _ = lst.accept()
        try:
            res["server"] = server(P.Wire(conn, log, "server"))
        except Exception as e:
            res["server"] = e
        log.tail = P.take()
        conn.close()

    th = threading.Thread(target=srv); th.start()
    c = socket.create_connection(lst.getsockname())
    err = None
    try:
        res["client"] = client(P.Wire(c, log, "client"))
    except Exception as e:
        err = e
        c.close()
    th.join(); c.close(); lst.close()
    if isinstance(res.get("server"), Exception):
        raise res["server"]
    if err is not None:
        raise err
    assert res["client"] == res["server"], "keys do not match"
    return log


class Mission:
    """one ground station and one satellite, with their chains, for one scenario"""

    def __init__(self, families=1, sat_families=1, root=None, epoch_pointers=False):
        self.nf = families
        self.ctx_mc, self.ctx_sat = P.SERVER_ID + b"/ground", P.SERVER_ID + b"/satellite"
        # ground: 3 epochs of independent seeds, 48 links; the satellite stores the head (and a root digest)
        self.seeds = [os.urandom(32) for _ in range(3)]
        self.mc = K.Chain(48, derive, self.seeds, families=families, ctx=self.ctx_mc, epoch_pointers=epoch_pointers)
        self.root = root                                    # (public key, sign, verify, signature length)
        self.sat = K.Verifier(self.mc.head(), [f.pk_len for f in FAMS[:families]], ctx=self.ctx_mc,
                              max_skip=16, root_digest=K.H(root[0]) if root else None, epoch_pointers=epoch_pointers)
        # satellite's own chain (seed on board), checked on the ground
        self.sc = K.Chain(8, derive, [os.urandom(32)], families=sat_families, ctx=self.ctx_sat)
        self.gnd = K.Verifier(self.sc.head(), [f.pk_len for f in FAMS[:sat_families]], ctx=self.ctx_sat)
        self.at, self.fam = 0, 0                            # link and family the satellite has installed
        self.sat_at, self.sat_fam = 0, 0
        self.launch = [MLKEM.keygen(), MLKEM.keygen()]      # launch keys: (ground), (satellite)

    def mc_key(self):
        if self.at == 0:
            return MLKEM, self.launch[0][0], self.launch[0][1]
        return FAMS[self.fam], self.mc.pk[self.fam][self.at], self.mc.secret(self.at, self.fam)

    def sat_key(self):
        if self.sat_at == 0:
            return MLKEM, self.launch[1][0], self.launch[1][1]
        return FAMS[self.sat_fam], self.sc.pk[self.sat_fam][self.sat_at], self.sc.secret(self.sat_at, self.sat_fam)

    def _on_board(self, shown):
        try:
            fam, pk, _ = self.sat.check(shown)
            return FAMS[fam], pk
        except K.Refused:
            if not self.root:
                raise
            return MLKEM, self.sat.check_reprovision(shown, MLKEM.pk_len, len(self.root[0]), self.root[3], self.root[2])

    def handshake(self, kem_e=MLKEM):
        ks, spk, sdk = self.sat_key()
        km, mpk, mdk = self.mc_key()
        return run(kem_e, ks, spk, sdk, km, mpk, mdk)

    def update(self, to=None, family=None, sat_family=None, kem_e=MLKEM, sat_update=True):
        """chained update of the ground's key to link `to` (default: the next), in `family`"""
        to = to or self.at + 1
        family = self.fam if family is None else family
        sat_family = self.sat_fam if sat_family is None else sat_family
        ks, spk, sdk = self.sat_key()
        up = self.mc.opening(self.at, to, family)
        down = self.sc.opening(self.sat_at, self.sat_at + 1, sat_family) if sat_update else b""
        log = run(kem_e, ks, spk, sdk, FAMS[family], self.mc.pk[family][to], self.mc.secret(to, family),
                  up=up, on_board=self._on_board, installed=self.sat.install,
                  down=down, on_ground=lambda box: self.gnd.check(box))
        self.at, self.fam = to, family
        if sat_update:
            self.gnd.install(); self.sat_at, self.sat_fam = self.sat_at + 1, sat_family
        self.sat.new_pass()
        return log

    def jump(self):
        """epoch jump: from the current link to the first link of the next epoch, in one update"""
        up, to = self.mc.jump_opening(self.at, self.fam)
        ks, spk, sdk = self.sat_key()
        down = self.sc.opening(self.sat_at, self.sat_at + 1, self.sat_fam)
        log = run(MLKEM, ks, spk, sdk, FAMS[self.fam], self.mc.pk[self.fam][to], self.mc.secret(to, self.fam),
                  up=up, on_board=self._on_board, installed=self.sat.install,
                  down=down, on_ground=lambda box: self.gnd.check(box))
        self.gnd.install(); self.sat_at += 1
        self.at = to
        self.sat.new_pass()
        return log

    def reprovision(self, counter=1):
        """emergency root: a NEW chain replaces the old one; its first key is installed in the same handshake"""
        root_pk, sign = self.root[0], self.root[1]
        new = K.Chain(48, derive, [os.urandom(32) for _ in range(3)], families=1, ctx=self.ctx_mc)
        body = counter.to_bytes(4, "big") + new.pk[0][1] + new.C[2]
        up = body + root_pk + sign(K.reprovision_message(self.ctx_mc, counter, new.pk[0][1], new.C[2]))
        ks, spk, sdk = self.sat_key()
        down = self.sc.opening(self.sat_at, self.sat_at + 1, self.sat_fam)
        log = run(MLKEM, ks, spk, sdk, MLKEM, new.pk[0][1], new.secret(1), up=up, on_board=self._on_board,
                  installed=self.sat.install, down=down, on_ground=lambda box: self.gnd.check(box))
        self.gnd.install(); self.sat_at += 1
        self.mc, self.at, self.fam = new, 1, 0
        self.sat.pk_lens = [MLKEM.pk_len]                   # the new chain has one family
        return log


def lms_root(h=5):
    pk, sk = lms.keygen(h)
    return pk, (lambda m: lms.sign(sk, m)), lms.verify, lms.sig_len(h)


def mldsa_root():
    pk, sk = P._DSA.keygen()
    return pk, (lambda m: P.DSA.sign(sk, m)), P.DSA.verify, len(P._DSA.sign(sk, b"x"))


def scenarios():
    rows = []
    add = lambda group, name, log: rows.append((group, name, log))
    m = Mission()
    add("reference", "Triple-KEM handshake, no update", m.handshake())
    add("reference", "routine update (hash chain)", m.update())
    for k in (1, 4, 16):
        add("a. revocation", f"update skipping {k} key{'s' if k > 1 else ''}", m.update(to=m.at + 1 + k))

    m = Mission(families=2)
    add("b. algorithm", "update, HQC alternative committed", m.update())
    add("b. algorithm", "update that switches the ground key to HQC", m.update(family=1))
    add("b. algorithm", "handshake, ground key on HQC", m.handshake())
    m = Mission(families=2, sat_families=2)
    m.update(family=1, sat_family=1)                        # both long-term keys move to HQC ...
    add("b. algorithm", "handshake, all three keys on HQC", m.handshake(kem_e=HQC))     # ... and the ephemeral one too
    add("b. algorithm", "update, all three keys on HQC", m.update(family=1, sat_family=1, kem_e=HQC))

    for label, root in ((f"LMS, 32 signatures", lms_root(5)), (f"LMS, 1,024 signatures", lms_root(10)),
                        (P.SUITE["dsa_name"], mldsa_root())):
        m = Mission(root=root)
        m.update()
        add("c. emergency root", f"re-provisioning, root {label}", m.reprovision())
        assert m.sat.root_counter == 1
        m.update()                                          # the new chain carries on

    m = Mission(epoch_pointers=True)                        # 3 epochs of 16 links, each link points to the next epoch
    add("d. epoch seed", "routine update, chain with epoch pointers", m.update())
    add("d. epoch seed", "update skipping 4 keys, chain with epoch pointers", m.update(to=m.at + 5))
    add("d. epoch seed", "jump to the next epoch (seed of this epoch stolen)", m.jump())
    assert m.at == 17 and m.mc.epoch_of(17) == 1
    return rows


def checks():
    """what must be refused, with the real handshake around it"""
    def refused(fn):
        try:
            fn(); return False
        except Exception:
            return True
    out = []
    m = Mission()
    m.update()
    thief = Mission()                                       # a thief with its own chain and keys
    up = thief.mc.opening(0, 1)
    ks, spk, sdk = m.sat_key()
    out.append(("thief's key and chain", refused(lambda: run(MLKEM, ks, spk, sdk, MLKEM, thief.mc.pk[0][1],
               thief.mc.secret(1), up=up, on_board=m._on_board, installed=m.sat.install))))
    stale = m.mc.opening(0, 1)                              # the link already installed
    out.append(("replay of an installed link", refused(lambda: run(MLKEM, ks, spk, sdk, MLKEM, m.mc.pk[0][1],
               m.mc.secret(1), up=stale, on_board=m._on_board, installed=m.sat.install))))
    m.sat.max_links = 1                                     # one link per pass
    m.update(sat_update=False); m.sat.links_this_pass = 1   # ... and a second one in the same pass
    out.append(("second rotation in one pass", refused(lambda: run(MLKEM, ks, spk, sdk, MLKEM, m.mc.pk[0][3],
               m.mc.secret(3), up=m.mc.opening(2, 3), on_board=m._on_board, installed=m.sat.install))))
    m2 = Mission(families=2)
    wrong = m2.mc.pk[1][1][:MLKEM.pk_len] + m2.mc.d[1][1] + m2.mc.C[2]      # an HQC key shown as an ML-KEM key
    out.append(("key shown as the other algorithm", refused(lambda: m2.sat.check(wrong))))
    m3 = Mission(root=lms_root(5)); m3.update()
    forged = Mission(root=lms_root(5))                      # a thief's root
    forged.sat, forged.mc, forged.at = m3.sat, m3.mc, m3.at
    out.append(("re-provisioning signed by a thief's root", refused(forged.reprovision)))
    m4 = Mission(epoch_pointers=True); m4.update(); m4.jump()             # the satellite is now in epoch 2
    ks, spk, sdk = m4.sat_key()
    stolen = [MLKEM.derive(m4.seeds[0], i) for i in range(1, 17)]       # every key of epoch 1, from its seed
    # the satellite encapsulates to the key it stores (link 17, epoch 2); the thief answers with each key of epoch 1
    out.append(("thief of the epoch-1 seed, after the jump", all(refused(lambda sk=sk: run(
        MLKEM, ks, spk, sdk, MLKEM, m4.mc.pk[0][17], sk)) for _, sk in stolen)))
    out.append(("jump replayed", refused(lambda: run(MLKEM, ks, spk, sdk, MLKEM, m4.mc.pk[0][17], m4.mc.secret(17),
               up=m4.mc.jump_opening(1)[0], on_board=m4._on_board, installed=m4.sat.install))))
    return out


if __name__ == "__main__":
    rng = np.random.default_rng(1)
    _, dur = ma.reference_passes()
    long = ma.long_passes(dur)                              # passes of at least 2 min
    uhf, tc = P.LINKS["UHF AX.25"], P.LINKS["CCSDS TC/TM"]
    links = [("UHF 1.2 kbit/s", P.variant(uhf, up=P.at_rate(uhf["up"], 1200), down=P.at_rate(uhf["down"], 1200))),
             ("UHF 9.6 kbit/s", uhf),
             ("CCSDS 1 ksym/s", P.variant(tc, up=P.at_rate(tc["up"], 1000 * 7 / 8)))]
    for what, ok in checks():
        print(f"{what + ':':44s}{'refused' if ok else 'ACCEPTED (BAD)'}")
        assert ok, what
    rows = scenarios()
    ref = sum(n for _, n, _, _ in P.handshake("kem_pre"))
    assert sum(n for _, n, _, _ in rows[0][2]) == ref, "the pluggable handshake differs from pq_satlink's Triple-KEM"
    print(f"\n{'':52s}{'bytes':>8s}{'uplink':>8s}" + "".join(f"{name:>22s}" for name, _ in links))
    out = []
    for group, name, lg in rows:
        tot = sum(n for _, n, _, _ in lg); up = sum(n for s, n, _, _ in lg if s == "client")
        rec = dict(group=group, name=name, bytes=tot, uplink=up, links={})
        cells = ""
        for lname, link in links:
            t = P.setup_times(lg, link, rng, 600)
            med = float(np.median(t)); fit = float(100 * np.mean(dur >= med)); done = float(100 * np.isfinite(t).mean())
            rec["links"][lname] = dict(seconds=med, fit=fit, fit_long=float(100 * np.mean(long >= med)), completed=done)
            cells += f"{med:11.1f} s {fit:6.1f}% "
        print(f"{name:52s}{tot:8d}{up:8d}{cells}")
        out.append(rec)
    # time against the UHF bit rate, for the second figure (its own random stream: the table above does not move)
    rng2 = np.random.default_rng(2)
    for rec, (_, _, lg) in zip(out, rows):
        rec["uhf_sweep"] = {}
        for rate in SWEEP_UHF:
            link = P.variant(uhf, up=P.at_rate(uhf["up"], rate), down=P.at_rate(uhf["down"], rate))
            med = float(np.median(P.setup_times(lg, link, rng2, 400)))
            rec["uhf_sweep"][f"{rate / 1000:g}"] = dict(seconds=med, fit=float(100 * np.mean(dur >= med)),
                                                        fit_long=float(100 * np.mean(long >= med)))
    meta = dict(level=P.LEVEL, kem=MLKEM.name, second_family=HQC.name, passes=len(dur),
                shortest_pass_s=float(dur.min()), median_pass_s=float(np.median(dur)),
                long_pass_s=ma.MIN_PASS_S, long_passes=int(len(long)), shortest_long_pass_s=float(long.min()),
                mission=ma.MISSION_LABEL, pass_source=ma.PASS_SOURCE)
    print(f"\npasses: {len(dur)} ({ma.PASS_SOURCE}); {len(long)} of at least {ma.MIN_PASS_S:.0f} s, the shortest of those {long.min():.1f} s")
    print("share of the passes of at least 2 min that each case fits, UHF sweep (kbit/s):")
    for rec in out:
        print(f"  {rec['name']:52s}" + "".join(f"{k:>6s}: {v['fit']:5.1f}% all, {v['fit_long']:5.1f}% long" for k, v in rec["uhf_sweep"].items()))
    json.dump(dict(meta=meta, rows=out), open(os.path.join(HERE, "extensions_rows.json"), "w"), indent=1)
    print("\nsaved extensions_rows.json (figure_extensions.py reads it)")
