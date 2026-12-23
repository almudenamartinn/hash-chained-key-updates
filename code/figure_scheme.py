"""Scheme of the protocol: the chain fixed before launch, one key update in orbit, and what an
update may carry. Byte counts are read from extensions_rows.json (run extensions.py first)."""
import json, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = os.path.dirname(os.path.abspath(__file__))
rows = {r["name"]: r for r in json.load(open(os.path.join(HERE, "extensions_rows.json")))["rows"]}
B_ROUTINE = rows["routine update (hash chain)"]["bytes"]
B_SKIP = rows["update skipping 1 key"]["bytes"] - B_ROUTINE
B_SWITCH = rows["update that switches the ground key to HQC"]["bytes"]
B_ROOT = rows["re-provisioning, root LMS, 32 signatures"]["bytes"]

INK, INK2, LINE = "#191919", "#666666", "#c2c2c2"
BLUE, BLUE_BG = "#257de0", "#eaf2fc"            # the ground
AQUA, AQUA_BG = "#00997b", "#e6f6f2"            # accepted
SAT, SAT_BG = "#8a6100", "#fdf4dc"              # what the satellite stores
RED, RED_BG = "#c0392b", "#fbecea"              # refused
GREY_BG = "#f4f4f4"

fig, ax = plt.subplots(figsize=(13, 10.6), dpi=200)
ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis("off")


def box(x, y, w, h, text, edge=LINE, face="white", size=9.5, color=INK, weight="normal", lw=1.2, ha="center"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.8", fc=face, ec=edge, lw=lw, zorder=2))
    ax.text(x + (w / 2 if ha == "center" else 1.2), y + h / 2, text, ha=ha, va="center", fontsize=size, color=color,
            weight=weight, zorder=3, linespacing=1.35)


def arrow(x0, y0, x1, y1, color=INK2, lw=1.3, style="-|>", ls="-"):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0), zorder=1,
                arrowprops=dict(arrowstyle=style, color=color, lw=lw, ls=ls, shrinkA=0, shrinkB=0, mutation_scale=11))


def heading(y, text):
    ax.text(0, y, text, fontsize=11.5, weight="bold", color=INK, va="center")
    ax.plot([0, 100], [y - 2.0, y - 2.0], color=LINE, lw=0.8)


# ------------------------------------------------------------------ (a) before launch
heading(98.5, "(a) Before launch, on the ground: every future key is fixed")
xs = [22, 40, 58, 76]                               # links 1, 2, ..., n
names = ["1", "2", r"\dots", "n"]
for x, e in zip([22, 40, 76], ["epoch 1", "epoch 2", "last epoch"]):
    box(x - 7.5, 89.5, 15, 4, f"secret seed, {e}", BLUE, BLUE_BG, 9)
ax.text(58, 91.3, "…", ha="center", va="center", fontsize=16, color=INK2)
ax.text(85.5, 84.6, "independent seeds,\nkept offline and apart:\na theft exposes one epoch", fontsize=8.5, color=INK2, va="center", linespacing=1.35)
for k, x in enumerate(xs):
    if k == 2:
        ax.text(x, 83.5, "…", ha="center", va="center", fontsize=16, color=INK2)
        ax.text(x, 76, "…", ha="center", va="center", fontsize=16, color=INK2)
        continue
    box(x - 6, 81.5, 12, 4, rf"key  $\mathrm{{pk}}_{{{names[k]}}}$", BLUE, "white", 10)
    box(x - 6, 74, 12, 4, rf"$C_{{{names[k]}}}$", INK2, GREY_BG, 11, weight="bold")
    arrow(x, 81.5, x, 78.1)
arrow(22, 89.5, 22, 85.6, BLUE); arrow(40, 89.5, 40, 85.6, BLUE); arrow(76, 89.5, 76, 85.6, BLUE)
box(88, 74, 8, 4, "end", LINE, "white", 9.5, INK2)
for x0, x1 in ((34, 28.1), (52, 46.1), (70, 64.1), (88, 82.1)):
    arrow(x0, 76, x1, 76)
ax.text(49, 70.3, r"each link:  $C_i = H(\,\mathrm{mission\ id}\ \Vert\ H(\mathrm{pk}_i)\ \Vert\ C_{i+1}\,)$"
        "     it fixes one key and every key after it", ha="center", fontsize=10.5, color=INK)
box(0, 71.6, 13.5, 16.2, "the satellite is\nlaunched with\n" r"$\mathrm{pk}_0$" ", link " r"$C_1$" "\nand the hash of the\nemergency root key\n(48 B each)", SAT, SAT_BG, 9)
arrow(16, 76, 13.6, 76, SAT)

# ------------------------------------------------------------------ (b) one update
heading(64.5, "(b) In orbit: one key update, inside the usual three-packet handshake")
GX, SX = 13, 62
ax.text(GX, 59.6, "Ground station", ha="center", fontsize=10.5, weight="bold", color=BLUE)
ax.text(SX, 59.6, "Satellite", ha="center", fontsize=10.5, weight="bold", color=SAT)
ax.plot([GX, GX], [40.6, 58], color=BLUE, lw=1, ls=(0, (3, 3)))
ax.plot([SX, SX], [40.6, 58], color=SAT, lw=1, ls=(0, (3, 3)))
box(SX + 6.5, 58.2, 31.5, 3.2, r"stores  $\mathrm{pk}_{i-1}$  and  $C_i$", SAT, SAT_BG, 9.5)

arrow(GX, 55, SX, 55, BLUE, 1.6)
ax.text((GX + SX) / 2, 56, r"packet 1:  new key $\mathrm{pk}_i$  and next link $C_{i+1}$", ha="center", fontsize=10, color=INK)
box(SX + 6.5, 50.6, 31.5, 5.6, r"$H(\,\mathrm{id}\ \Vert\ H(\mathrm{pk}_i)\ \Vert\ C_{i+1}\,) = C_i$ ?" "\nno: refuse and keep everything", INK2, "white", 9.5)

arrow(SX, 48.2, GX, 48.2, SAT, 1.6)
ax.text((GX + SX) / 2, 49.2, r"packet 2:  a secret that only the owner of $\mathrm{pk}_i$ can open", ha="center", fontsize=10, color=INK)

arrow(GX, 43.4, SX, 43.4, BLUE, 1.6)
ax.text((GX + SX) / 2, 44.4, "packet 3:  confirmation computed from that secret", ha="center", fontsize=10, color=INK)
box(SX + 6.5, 40.4, 31.5, 5.6, r"install $\mathrm{pk}_i$,  store $C_{i+1}$,  forget $C_i$" "\n(an old link can never be opened again)", AQUA, AQUA_BG, 9.5)
ax.text(GX, 37.4, "If a packet is lost: the satellite installs nothing and keeps its old key and link; the ground sends the same update again.",
        fontsize=9, color=INK2, va="center")

# ------------------------------------------------------------------ (c) what an update may carry
heading(32.5, "(c) What packet 1 may carry: the satellite accepts only what opens its stored link")
W, H0, Y = 23.6, 13.2, 14.0
cards = [("Next key", r"$\mathrm{pk}_i \ \Vert\ C_{i+1}$", f"routine update\n{B_ROUTINE:,} B in all"),
         ("Skip leaked keys", r"$H(\mathrm{pk}_i)\ \Vert\ \mathrm{pk}_{i+1} \ \Vert\ C_{i+2}$", f"a skipped key travels as its\nhash: +{B_SKIP} B for each"),
         ("Switch algorithm", r"$H(\mathrm{pk}_i^A)\ \Vert\ \mathrm{pk}_i^B \ \Vert\ C_{i+1}$", "each link commits to one key\nper algorithm; no signature"),
         ("New chain (emergency)", r"$\mathrm{pk}'\ \Vert\ C'\ \Vert\ \mathrm{root\ key}\ \Vert\ \mathrm{signature}$", f"root key must match the hash\nstored on board; {B_ROOT:,} B")]
for k, (title, payload, note) in enumerate(cards):
    x = k * (W + 1.85)
    ax.add_patch(FancyBboxPatch((x, Y), W, H0, boxstyle="round,pad=0,rounding_size=0.8", fc=AQUA_BG, ec=AQUA, lw=1.2, zorder=2))
    ax.text(x + W / 2, Y + H0 - 2.1, title, ha="center", va="center", fontsize=10.5, weight="bold", color=INK, zorder=3)
    ax.text(x + W / 2, Y + H0 - 5.9, payload, ha="center", va="center", fontsize=10, color=INK, zorder=3)
    ax.text(x + W / 2, Y + 2.9, note, ha="center", va="center", fontsize=8.8, color=INK2, zorder=3, linespacing=1.35)
box(0, 3.2, 100, 7.6, "", RED, RED_BG)
ax.text(1.5, 8.6, "Refused, even from a thief who holds the current key, the pre-shared key and every future key:", fontsize=9.8, weight="bold",
        color=INK, va="center", zorder=3)
ax.text(1.5, 5.3, "a key of its own   ·   an honest key with a link of its own   ·   a link already used   ·   "
        "more links in one pass than the limit   ·   a root key that does not match", fontsize=9.3, color=INK, va="center", zorder=3)
ax.text(0, 0.6, "H is SHA-384 (48 bytes). Byte counts: complete handshake with the update, both directions, NIST category 3 (ML-KEM-768 + X25519), measured by our implementation.",
        fontsize=7.6, color=INK2, va="center")

for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"scheme.{e}"), bbox_inches="tight")
