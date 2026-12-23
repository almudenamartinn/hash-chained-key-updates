"""keychain.py -- the chain of committed future keys, as one small module (hash calls only).

The final form of the chain of section 4, with every extension in one place:

  link       C_i = H(ctx || H(pk_i^A) [|| H(pk_i^B)] || C_{i+1}),   C_{n+1} = H(ctx || "end")
             ctx is a mission or satellite identifier: a chain cannot be reused on another satellite.
             Each link commits to the HASH of the key, so a skipped key costs one digest (48 B).
  families   one or two keys per link (algorithm agility). The position in the link is the family:
             a key can only be opened as the algorithm it was committed for.
  skip       an update may jump over up to `max_skip` links (revoking those keys).
  epochs     the keys come from several independent seeds, one per block of links, so the theft of
             one seed exposes one block and not the whole mission.
  limit      the verifier advances at most `max_links_per_pass` links between two calls of
             new_pass(), which bounds a forced advance.
  pointer    (optional, epoch_pointers=True) every link also commits to the head of the NEXT epoch:
             C_i = H(ctx || digests_i || C_{i+1} || E_i), E_i = C_{first link of the next epoch}.
             A JUMP opens C_i to (digests_i, C_{i+1}) and then E_i to the first key of the next epoch,
             so the operator can move the verifier past a stolen epoch seed in ONE update. Cost: 48 B
             more in every update (E travels with the link), no extra state. A SKIPPED link still
             costs 48 B: its pointer is not sent. Within an epoch every link has the pointer of the
             target link; at an epoch boundary the pointer of the last link is the commitment the
             verifier has just computed. The verifier tries the possible boundary positions (none, or
             after each skipped link); a skip may cross at most one boundary (epochs longer than
             max_skip guarantee it). At most
             max_jumps_per_pass jumps between two calls of new_pass().
  root       the verifier may also store the digest of an emergency signing key. A message signed by
             that key (with a counter that only grows) replaces the stored key and commitment:
             a new chain, a new party or a new algorithm.

Chain      the side that owns the keys (the ground, for its own chain; built before launch).
Verifier   the side that stores one commitment (the satellite, for the ground's chain).
           check() only looks; install() commits after the handshake's key confirmation; abort()
           forgets a pending update (timeout). This is the two-step rule of the Tamarin models.

Wire format of an update (no type byte: the byte counts of the paper are kept). For k skipped links
and the key of family f:
     k x ( H(pk^A) [|| H(pk^B)] )  ||  link fields, the key of family f in full and the other as its
     digest  ||  C_next
The verifier tries every layout the length allows; only the right one opens the stored commitment.
"""
import hashlib, hmac

HL = 48                                         # bytes of one SHA-384 digest


def H(b):
    return hashlib.sha384(b).digest()


class Refused(Exception):
    """the verifier refuses what it was shown; its state is unchanged"""


class Chain:
    """Owner side. derive(family, seed, i) -> (public key, secret key) is the key generation from a seed."""

    def __init__(self, n, derive, seeds, families=1, ctx=b"", per_epoch=None, epoch_pointers=False):
        self.n, self.derive, self.seeds, self.nf, self.ctx = n, derive, list(seeds), families, ctx
        self.ptr = epoch_pointers
        self.per_epoch = per_epoch or -(-n // len(self.seeds))
        assert self.per_epoch * len(self.seeds) >= n, "not enough seeds for n links"
        self.pk = [[None] + [derive(f, self.seed_of(i), i)[0] for i in range(1, n + 1)] for f in range(families)]
        self.d = [[None] + [H(pk) for pk in row[1:]] for row in self.pk]
        self.C = [None] * (n + 2)
        self.C[n + 1] = H(ctx + b"end")
        for i in range(n, 0, -1):
            self.C[i] = H(ctx + self._digests(i) + self.C[i + 1] + self._E(i))

    def _digests(self, i):
        return b"".join(self.d[f][i] for f in range(self.nf))

    def next_epoch_start(self, i):
        """first link of the epoch after the one of link i (n + 1 if there is none)"""
        return min((self.epoch_of(i) + 1) * self.per_epoch + 1, self.n + 1)

    def _E(self, i):
        """the pointer field of link i (empty without epoch pointers)"""
        return self.C[self.next_epoch_start(i)] if self.ptr else b""

    def epoch_of(self, i):
        return (i - 1) // self.per_epoch

    def seed_of(self, i):
        return self.seeds[self.epoch_of(i)]

    def secret(self, i, family=0):
        """secret key of link i, re-derived from the seed of its epoch (nothing else is stored)"""
        return self.derive(family, self.seed_of(i), i)[1]

    def head(self):
        """what the verifier stores at launch"""
        return self.C[1]

    def opening(self, current, target, family=0):
        """update from link `current` (0 = the launch key) to link `target`, with the key of `family`"""
        assert current < target <= self.n, "nothing left to open"
        if self.ptr:
            crossings = sum(self.epoch_of(s) != self.epoch_of(s + 1) for s in range(current + 1, target))
            assert crossings <= 1, "a skip may cross at most one epoch boundary"
        skipped = b"".join(self._digests(s) for s in range(current + 1, target))
        return skipped + self._link(target, family)

    def _link(self, i, family):
        fields = b"".join(self.pk[f][i] if f == family else self.d[f][i] for f in range(self.nf))
        return fields + self.C[i + 1] + self._E(i)

    def jump_opening(self, current, family=0):
        """JUMP from link `current` to the first link of the epoch after the one of link current+1.
        Returns (payload, target). Wire: digests of link a=current+1 || C_{a+1} || link of the target."""
        assert self.ptr, "chain built without epoch pointers"
        a = current + 1
        t = self.next_epoch_start(a)
        assert t <= self.n, "no next epoch to jump to"
        return self._digests(a) + self.C[a + 1] + self._link(t, family), t


class Verifier:
    """Stores one commitment (48 B), optionally the digest of an emergency root (48 B + a counter)."""

    def __init__(self, commitment, pk_lens, ctx=b"", max_skip=16, max_links_per_pass=None,
                 root_digest=None, epoch_pointers=False, max_jumps_per_pass=1):
        self.ptr, self.max_jumps, self.jumps_this_pass = epoch_pointers, max_jumps_per_pass, 0
        self.C, self.pk_lens, self.ctx, self.max_skip = commitment, list(pk_lens), ctx, max_skip
        self.max_links = max_links_per_pass if max_links_per_pass is not None else max_skip + 1
        self.root_digest, self.root_counter = root_digest, 0
        self.links_this_pass, self.pending = 0, None

    def new_pass(self):
        self.links_this_pass = self.jumps_this_pass = 0

    def check(self, payload):
        """(family, public key, links skipped) if `payload` opens the stored commitment; else Refused.
        For a jump, links skipped is None (the verifier does not learn how many links it passed)."""
        nf, E = len(self.pk_lens), (HL if self.ptr else 0)
        unit = HL * nf                                      # one skipped link: its digests only
        for fam, L in enumerate(self.pk_lens):
            link_len = L + HL * (nf - 1) + HL + E           # key, other digests, C_next (, pointer)
            k, extra = divmod(len(payload) - link_len, unit)
            if not extra and 0 <= k <= self.max_skip:
                o = k * unit
                c_t, c_next, e_t = self._open_link(payload[o:], fam, L)
                for b in ([None] + list(range(k)) if self.ptr else [None]):   # where the epoch boundary is
                    c, e = c_t, e_t
                    for s in range(k - 1, -1, -1):          # one hash per skipped link
                        if s == b:
                            e = c                           # last link of its epoch: E = C of the next link
                        c = H(self.ctx + payload[s * unit:(s + 1) * unit] + c + e)
                    if hmac.compare_digest(c, self.C):
                        if self.links_this_pass + k + 1 > self.max_links:
                            raise Refused("rotation limit for this pass reached")
                        self.pending = (c_next, k + 1, None, False)
                        return fam, self._key(payload[o:], fam, L), k
            if self.ptr and len(payload) == HL * nf + HL + link_len:     # jump
                d_a, c_a1 = payload[:HL * nf], payload[HL * nf:HL * nf + HL]
                e, c_next, _ = self._open_link(payload[HL * nf + HL:], fam, L)
                if hmac.compare_digest(H(self.ctx + d_a + c_a1 + e), self.C):
                    if self.jumps_this_pass + 1 > self.max_jumps:
                        raise Refused("jump limit for this pass reached")
                    self.pending = (c_next, 1, None, True)
                    return fam, self._key(payload[HL * nf + HL:], fam, L), None
        raise Refused("the update does not open the stored commitment")

    def _fields(self, link, fam, L):
        nf, o, fields = len(self.pk_lens), 0, []
        for f in range(nf):
            if f == fam:
                fields.append(H(link[o:o + L])); o += L
            else:
                fields.append(link[o:o + HL]); o += HL
        return fields, o

    def _key(self, link, fam, L):
        return link[fam * HL: fam * HL + L]

    def _open_link(self, link, fam, L):
        """(commitment of this link, its C_next, its pointer) from a link in wire form"""
        fields, o = self._fields(link, fam, L)
        c_next, e = link[o:o + HL], link[o + HL:]
        return H(self.ctx + b"".join(fields) + c_next + e), c_next, e

    def check_reprovision(self, payload, pk_len, root_pk_len, sig_len, verify):
        """Emergency root. payload = counter (4 B) || new key || new commitment || root public key ||
        signature over ctx || "reprovision" || counter || new key || new commitment.
        verify(root public key, message, signature) -> bool is the signature scheme's verification."""
        if self.root_digest is None:
            raise Refused("no emergency root on board")
        if len(payload) != 4 + pk_len + HL + root_pk_len + sig_len:
            raise Refused("malformed re-provisioning")
        counter = int.from_bytes(payload[:4], "big")
        pk, c_new = payload[4:4 + pk_len], payload[4 + pk_len:4 + pk_len + HL]
        root_pk, sig = payload[4 + pk_len + HL:-sig_len], payload[-sig_len:]
        if not hmac.compare_digest(H(root_pk), self.root_digest):
            raise Refused("root public key does not open the stored digest")
        if counter <= self.root_counter:
            raise Refused("re-provisioning counter did not grow")
        if not verify(root_pk, self.ctx + b"reprovision" + payload[:4 + pk_len + HL], sig):
            raise Refused("root signature does not verify")
        self.pending = (c_new, 0, counter, False)
        return pk

    def install(self):
        """commit what check() accepted (call it after the key confirmation of the handshake)"""
        assert self.pending is not None, "nothing to install"
        self.C, links, counter, jump = self.pending
        self.links_this_pass += links
        self.jumps_this_pass += int(jump)
        if counter is not None:
            self.root_counter = counter
        self.pending = None

    def abort(self):
        self.pending = None


def reprovision_message(ctx, counter, pk, c_new):
    """what the offline root signs"""
    return ctx + b"reprovision" + counter.to_bytes(4, "big") + pk + c_new
