"""Tests of keychain.py and lms.py. Hash calls only: no KEM library needed.
Run with: python test_keychain.py"""
import hashlib, os
import keychain as K
import lms

LA, LB = 1216, 4546                             # ML-KEM-768 + X25519, HQC-3 + X25519 (public key bytes)


def derive(lens):
    def f(family, seed, i):                     # stand-in key generation: a key is a hash of (seed, family, i)
        sk = hashlib.sha3_256(seed + bytes([family]) + i.to_bytes(4, "big")).digest()
        return hashlib.shake_256(b"pk" + sk).digest(lens[family]), sk
    return f


def refused(fn):
    try:
        fn(); return False
    except K.Refused:
        return True


def test_single_family():
    ch = K.Chain(40, derive([LA]), [b"s1"], ctx=b"SAT-0001")
    sat = K.Verifier(ch.head(), [LA], ctx=b"SAT-0001", max_skip=16, max_links_per_pass=100)
    assert len(ch.opening(0, 1)) == LA + 48
    assert sat.check(ch.opening(0, 1)) == (0, ch.pk[0][1], 0); sat.install()
    assert refused(lambda: sat.check(ch.opening(0, 1))), "an installed link opened again"
    assert len(ch.opening(1, 6)) == 4 * 48 + LA + 48                         # 48 B per skipped key
    assert sat.check(ch.opening(1, 6)) == (0, ch.pk[0][6], 4); sat.install()
    assert refused(lambda: sat.check(ch.opening(1, 3))), "rollback to a skipped link"
    thief = os.urandom(LA)
    assert refused(lambda: sat.check(thief + ch.C[8])), "thief's key"
    assert refused(lambda: sat.check(ch.pk[0][7] + K.H(b"planted"))), "planted commitment"
    assert refused(lambda: sat.check(ch.opening(6, 24))), "more than max_skip"
    assert sat.check(ch.opening(6, 23))[2] == 16; sat.abort()                # a timeout leaves the state alone
    assert sat.check(ch.opening(6, 7))[2] == 0; sat.install()
    last = K.Verifier(ch.C[40], [LA], ctx=b"SAT-0001")
    assert last.check(ch.opening(39, 40))[1] == ch.pk[0][40]; last.install()
    assert last.C == K.H(b"SAT-0001" + b"end")


def test_context():
    ch = K.Chain(4, derive([LA]), [b"s1"], ctx=b"SAT-0001")
    other = K.Verifier(ch.head(), [LA], ctx=b"SAT-0002")
    assert refused(lambda: other.check(ch.opening(0, 1))), "chain accepted under another identifier"


def test_two_families():
    for lens in ([LA, LB], [LA, LA]):           # equal lengths: only the POSITION tells the families apart
        ch = K.Chain(8, derive(lens), [b"s1"], families=2, ctx=b"m")
        sat = K.Verifier(ch.head(), lens, ctx=b"m", max_links_per_pass=100)
        assert len(ch.opening(0, 1, 0)) == lens[0] + 48 + 48                 # the option costs one digest
        assert sat.check(ch.opening(0, 1, 0))[0] == 0; sat.abort()
        fam, pk, k = sat.check(ch.opening(0, 1, 1))
        assert (fam, pk, k) == (1, ch.pk[1][1], 0); sat.abort()
        swapped = K.H(ch.pk[1][1]) + ch.pk[0][1] + ch.C[2] if lens[0] == lens[1] else None
        if swapped:
            assert refused(lambda: sat.check(swapped)), "a key opened in the other family's position"
        wrong = ch.pk[1][1][:lens[0]] + ch.d[1][1] + ch.C[2]
        assert refused(lambda: sat.check(wrong)), "family B key presented as family A"
        sat.check(ch.opening(0, 3, 1)); sat.install()                        # skip two links, switch to B
        assert len(ch.opening(0, 3, 1)) == 2 * 96 + 48 + lens[1] + 48
        assert sat.check(ch.opening(3, 4, 0))[0] == 0                        # and back to A


def test_epochs():
    seeds = [b"epoch-1", b"epoch-2", b"epoch-3"]
    ch = K.Chain(12, derive([LA]), seeds)
    assert [ch.epoch_of(i) for i in (1, 4, 5, 8, 9, 12)] == [0, 0, 1, 1, 2, 2]
    stolen = seeds[0]                           # the thief of epoch 1 derives its four keys and no other
    assert all(derive([LA])(0, stolen, i)[0] == ch.pk[0][i] for i in range(1, 5))
    assert all(derive([LA])(0, stolen, i)[0] != ch.pk[0][i] for i in range(5, 13))
    assert ch.secret(7) == derive([LA])(0, seeds[1], 7)[1]
    sat = K.Verifier(ch.head(), [LA], max_links_per_pass=100)                # one chain across the epochs
    for i in range(1, 13):
        sat.check(ch.opening(i - 1, i)); sat.install()


def test_rotation_limit():
    ch = K.Chain(40, derive([LA]), [b"s1"])
    sat = K.Verifier(ch.head(), [LA], max_skip=4, max_links_per_pass=2)
    sat.check(ch.opening(0, 1)); sat.install()
    sat.check(ch.opening(1, 2)); sat.install()
    assert refused(lambda: sat.check(ch.opening(2, 3))), "third link in one pass"
    sat.new_pass()
    assert refused(lambda: sat.check(ch.opening(2, 5))), "a skip that passes the limit"
    sat.check(ch.opening(2, 4)); sat.install()
    worst = 40 // 2                             # an attacker with every future key needs at least this many passes
    assert worst == 20


def test_lms():
    pk, sk = lms.keygen(5)
    assert len(pk) == lms.PK_LEN == 56 and lms.sig_len(5) == 1292 and lms.sig_len(10) == 1452
    s0, s1 = lms.sign(sk, b"first"), lms.sign(sk, b"second")
    assert len(s0) == 1292 and lms.leaf_number(s0) == 0 and lms.leaf_number(s1) == 1
    assert lms.verify(pk, b"first", s0) and lms.verify(pk, b"second", s1)
    assert not lms.verify(pk, b"first", s1) and not lms.verify(pk, b"other", s0)
    for pos in (0, 5, 40, 700, 1200, 1291):                                  # one flipped bit anywhere
        bad = bytearray(s0); bad[pos] ^= 1
        assert not lms.verify(pk, b"first", bytes(bad))
    assert not lms.verify(lms.keygen(5)[0], b"first", s0) and not lms.verify(pk, b"first", s0[:-1])
    for _ in range(30):
        last = lms.sign(sk, b"m")
    assert lms.leaf_number(last) == 31 and lms.verify(pk, b"m", last)
    try:
        lms.sign(sk, b"one too many"); raise AssertionError("signed with an exhausted key")
    except ValueError:
        pass


def test_reprovision():
    ctx = b"SAT-0001"
    root_pk, root_sk = lms.keygen(5)
    ch = K.Chain(4, derive([LA]), [b"s1"], ctx=ctx)
    sat = K.Verifier(ch.head(), [LA], ctx=ctx, root_digest=K.H(root_pk))
    new = K.Chain(4, derive([LA]), [b"new seed"], ctx=ctx)                   # a new chain made on the ground
    def message(counter, pk, c, signer=root_sk, shown=root_pk):
        body = counter.to_bytes(4, "big") + pk + c
        return body + shown + lms.sign(signer, ctx + b"reprovision" + body)
    args = (LA, lms.PK_LEN, lms.sig_len(5), lms.verify)
    thief_pk, thief_sk = lms.keygen(5)
    assert refused(lambda: sat.check_reprovision(message(1, new.pk[0][1], new.C[2], thief_sk, thief_pk), *args)), "thief's root"
    assert refused(lambda: sat.check_reprovision(message(1, new.pk[0][1], new.C[2], thief_sk, root_pk), *args)), "forged signature"
    good = message(1, new.pk[0][1], new.C[2])
    assert K.reprovision_message(ctx, 1, new.pk[0][1], new.C[2]) == ctx + b"reprovision" + good[:4 + LA + 48]
    tampered = good[:4] + os.urandom(LA) + good[4 + LA:]
    assert refused(lambda: sat.check_reprovision(tampered, *args)), "signature over another key"
    assert sat.check_reprovision(good, *args) == new.pk[0][1]; sat.install()
    assert refused(lambda: sat.check_reprovision(good, *args)), "replayed re-provisioning"
    assert refused(lambda: sat.check(ch.opening(0, 1))), "the old chain still opens"
    sat.check(new.opening(1, 2)); sat.install()                              # the new chain carries on
    bare = K.Verifier(ch.head(), [LA], ctx=ctx)
    assert refused(lambda: bare.check_reprovision(good, *args)), "re-provisioned without a root on board"


def test_epoch_jump():
    """epoch pointers: every link commits to the head of the next epoch; a jump crosses an epoch in one update"""
    seeds = [b"e1", b"e2", b"e3", b"e4"]
    ch = K.Chain(40, derive([LA]), seeds, ctx=b"SAT-0001", epoch_pointers=True)          # 4 epochs of 10 links
    sat = K.Verifier(ch.head(), [LA], ctx=b"SAT-0001", epoch_pointers=True, max_links_per_pass=100)
    assert len(ch.opening(0, 1)) == LA + 48 + 48                             # the pointer costs 48 B per update
    assert sat.check(ch.opening(0, 1)) == (0, ch.pk[0][1], 0); sat.install()
    assert len(ch.opening(1, 4)) == 2 * 48 + LA + 96                         # a skipped link: still 48 B
    assert sat.check(ch.opening(1, 4))[2] == 2; sat.install()                # skip still works
    up, t = ch.jump_opening(4)
    assert t == 11 and len(up) == 48 + 48 + LA + 96                          # jump: 96 B more than an update
    assert sat.check(up) == (0, ch.pk[0][11], None); sat.install()           # first key of epoch 2, in one update
    assert ch.epoch_of(11) == 1 and sat.C == ch.C[12]
    up2, t2 = ch.jump_opening(11)
    assert t2 == 21 and refused(lambda: sat.check(up2)), "a second jump in the same pass"
    sat.new_pass()
    assert sat.check(up2)[1] == ch.pk[0][21]; sat.abort()                    # allowed in the next pass
    assert refused(lambda: sat.check(ch.jump_opening(4)[0])), "replay of the jump already made"
    assert refused(lambda: sat.check(ch.opening(4, 5))), "back into the stolen epoch"
    thief = K.Chain(40, derive([LA]), [b"e1", b"x2", b"x3", b"x4"], ctx=b"SAT-0001", epoch_pointers=True)
    assert refused(lambda: sat.check(thief.jump_opening(11)[0])), "a jump into an epoch the thief made up"
    fake = ch._digests(12) + ch.C[13] + os.urandom(LA) + ch.C[22] + ch.C[31]
    assert refused(lambda: sat.check(fake)), "a jump to a key that is not the committed one"
    plain = K.Verifier(ch.head(), [LA], ctx=b"SAT-0001")                     # verifier built without pointers
    assert refused(lambda: plain.check(ch.opening(0, 1))), "pointer chain opened by a verifier without pointers"
    sat.check(ch.opening(11, 12)); sat.install()                             # normal updates carry on
    assert sat.check(ch.opening(12, 18))[2] == 5; sat.install()              # skip inside epoch 2
    sat.new_pass()
    assert sat.check(ch.opening(18, 23))[2] == 4; sat.install()              # skip across the boundary 20|21
    sat.new_pass()
    assert sat.check(ch.opening(23, 31))[2] == 7; sat.install()              # target is the first link of epoch 4
    swapped = ch._digests(33) + ch._digests(32) + ch._link(34, 0)            # skipped digests in the wrong order
    assert refused(lambda: sat.check(swapped)), "skipped links reordered"
    try:
        ch.opening(8, 27); assert False, "a skip over two boundaries"
    except AssertionError as e:
        assert "at most one epoch boundary" in str(e)
    last = K.Chain(10, derive([LA]), [b"a", b"b"], epoch_pointers=True)      # 2 epochs of 5
    assert last.jump_opening(2)[1] == 6
    try:
        last.jump_opening(7); assert False, "jump out of the last epoch"
    except AssertionError as e:
        assert "no next epoch" in str(e)


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t(); print(f"ok  {t.__name__}")
    print(f"{len(tests)} tests passed")
