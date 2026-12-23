"""other_domains.py -- the same question outside space: what does it cost a constrained device to be
told "this new key is authorised", with each mechanism, on a duty-cycled IoT radio?

The mechanisms are compared by the bytes they ADD to the delivery of one new long-term KEM key (the
key itself travels in every case), and those bytes are turned into air time and elapsed time on:
  LoRaWAN EU868 DR0   250 bit/s,   51-byte application payload   (SF12 / 125 kHz)
  LoRaWAN EU868 DR5   5,470 bit/s, 222-byte application payload  (SF7 / 125 kHz)
both under the 1% duty cycle of the default EU868 channels, with 13 bytes of LoRaWAN frame overhead
(LoRaWAN Regional Parameters RP002, EU863-870), and for reference on the slowest satellite link of
the paper (UHF AX.25 at 1.2 kbit/s, 256-byte frames, 20 bytes of framing, no duty cycle).

A deliberately simple model, stated so that it can be redone by hand: frames = ceil(bytes / payload);
air time = (bytes + frames x overhead) x 8 / bit rate (indicative physical bit rate: no preamble, no
retransmissions, no downlink scheduling); elapsed time = air time / duty cycle. It is an order of
magnitude, not a LoRaWAN design.

Sizes: hash-chain link 48 B (SHA-384); LMS signature 1,292 B (RFC 8554, SHA-256, w = 8, height 5);
ML-DSA-65 signature 3,309 B (FIPS 204); SLH-DSA-192s signature 16,224 B (FIPS 205); UPKE ciphertext
44.9 kB for 2^5 updates (the smallest lattice instantiation in the survey used in the paper).
Run with: python other_domains.py     (writes other_domains.json and other_domains.png / .pdf)
"""
import json, math, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
KEY = 1184 + 32                                  # the new key itself (ML-KEM-768 + X25519), sent in every case
MECH = [("Hash chain (this work)", 48, "48 B", "chain"),
        ("Hash chain, skipping 4 keys", 48 * 5, "48 B", "chain"),
        ("Signing root, LMS", 1292, "56 B", "sig"),
        ("Signing root, ML-DSA-65", 3309, "1,952 B", "sig"),
        ("Signing root, SLH-DSA-192s", 16224, "48 B", "sig"),
        ("Updatable encryption (UPKE), 2\u2075 updates", 44900, "n/a", "upke")]
LINKS = [("LoRaWAN EU868, DR0 (250 bit/s)", 250, 51, 13, 0.01),
         ("LoRaWAN EU868, DR5 (5,470 bit/s)", 5470, 222, 13, 0.01),
         ("Satellite UHF, 1.2 kbit/s", 1200, 256, 20, 1.0)]


def cost(nbytes, rate, payload, overhead, duty):
    frames = math.ceil(nbytes / payload)
    air = (nbytes + frames * overhead) * 8 / rate
    return frames, air, air / duty


def human(s):
    return f"{s:.0f} s" if s < 90 else f"{s / 60:.0f} min" if s < 5400 else f"{s / 3600:.1f} h" if s < 172800 else f"{s / 86400:.1f} days"


rows = []
for name, extra, stored, kind in MECH:
    rec = dict(mechanism=name, extra_bytes=extra, stored_on_device=stored, kind=kind, links={})
    for lname, rate, payload, overhead, duty in LINKS:
        f, air, wall = cost(extra, rate, payload, overhead, duty)
        f2, air2, wall2 = cost(extra + KEY, rate, payload, overhead, duty)
        rec["links"][lname] = dict(frames=f, air_s=air, elapsed_s=wall, with_key_frames=f2, with_key_elapsed_s=wall2)
    rows.append(rec)
json.dump(dict(key_bytes=KEY, rows=rows), open(os.path.join(HERE, "other_domains.json"), "w"), indent=1)

print(f"{'authorising one new key: bytes added':46s}{'bytes':>8s}" + "".join(f"{l[0]:>34s}" for l in LINKS))
for r in rows:
    print(f"{r['mechanism']:46s}{r['extra_bytes']:8,d}" + "".join(
        f"{r['links'][l[0]]['frames']:>12d} fr {human(r['links'][l[0]]['elapsed_s']):>17s}" for l in LINKS))
k = cost(KEY, *LINKS[0][1:])
print(f"(the new key itself, {KEY:,} B: {k[0]} frames, {human(k[2])} on {LINKS[0][0]})")

INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
COL = {"chain": "#257de0", "sig": "#f47230", "upke": "#00b894"}
LEG = [("chain", "hash chain"), ("sig", "offline signing root"), ("upke", "updatable encryption")]
fig, axes = plt.subplots(1, 2, figsize=(12.6, 3.9), dpi=200, sharey=True)
y = list(range(len(rows)))[::-1]
for ax, (lname, *_), tag in zip(axes, LINKS[:2], "ab"):
    v = [r["links"][lname]["elapsed_s"] for r in rows]
    ax.barh(y, v, 0.55, color=[COL[r["kind"]] for r in rows], zorder=3)
    for yy, s, r in zip(y, v, rows):
        ax.text(s * 1.18, yy, human(s), va="center", fontsize=9, color=INK)
    lo = min(v) * 0.45
    ax.set_xscale("log"); ax.set_xlim(lo, max(v) * 9)
    ticks = [10, 60, 600, 3600, 6 * 3600, 86400, 7 * 86400]
    names = ["10 s", "1 min", "10 min", "1 h", "6 h", "1 day", "1 week"]
    keep = [(t, l) for t, l in zip(ticks, names) if lo < t < max(v) * 9]
    ax.set_xticks([t for t, _ in keep], [l for _, l in keep])
    ax.minorticks_off()
    ax.xaxis.grid(True, color=GRID, lw=0.8, zorder=0); ax.set_axisbelow(True)
    ax.set_title(f"({tag}) {lname}, 1% duty cycle", loc="left", fontsize=10.5, color=INK)
    ax.set_xlabel("elapsed time to deliver the authorisation of one new key", color=INK2, fontsize=9)
    ax.tick_params(colors=INK2, labelsize=8.8)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(AXIS); ax.tick_params(axis="y", length=0)
axes[0].set_yticks(y, [f"{r['mechanism']}  ({r['extra_bytes']:,} B)" for r in rows], fontsize=9.2)
for lab in axes[0].get_yticklabels():
    lab.set_color(INK)
fig.legend([plt.Rectangle((0, 0), 1, 1, color=COL[k]) for k, _ in LEG], [l for _, l in LEG], frameon=False, fontsize=8.8, ncol=3,
           loc="lower left", bbox_to_anchor=(0.0, -0.06), labelcolor=INK2)
fig.text(0.0, -0.135, f"Bytes added to the delivery of one new key (the key itself, {KEY:,} B, travels in every case). Frames = bytes / payload; air time at the indicative physical bit rate with 13 B of\n"
         "LoRaWAN overhead per frame; elapsed time = air time / duty cycle. No preamble, retransmission or downlink scheduling: an order of magnitude, not a LoRaWAN design.",
         fontsize=7, color=INK2, va="top")
fig.tight_layout()
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"other_domains.{e}"), bbox_inches="tight", pad_inches=0.06)
