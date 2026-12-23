"""Clarification figure: WHEN the chain is used, and what it adds to each Triple-KEM packet.
The key update is not a separate exchange: it rides inside the three packets of the handshake.
Segment sizes follow from the key and ciphertext sizes (NIST category 3) and are checked against
the totals measured by extensions.py (extensions_rows.json)."""
import json, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

HERE = os.path.dirname(os.path.abspath(__file__))
rows = {r["name"]: r for r in json.load(open(os.path.join(HERE, "extensions_rows.json")))["rows"]}
PLAIN, UPDATE = rows["Triple-KEM handshake, no update"]["bytes"], rows["routine update (hash chain)"]["bytes"]

PK, CT, TAG, HL, KID, FRAME = 1184 + 32, 1088 + 32, 16, 48, 2, 8     # hybrid ML-KEM-768 + X25519; AEAD tag; SHA-384; key id; local framing
GREY, BLUE, YELLOW = "#b4b4b4", "#257de0", "#f2a600"
INK, INK2, LINE = "#191919", "#666666", "#c2c2c2"
P1 = [("encapsulation to the\nsatellite's key", CT + TAG, GREY), ("ephemeral key", KID + PK + TAG, GREY),
      ("NEW ground key", PK, BLUE), ("next link", HL, BLUE)]
P2 = [("encapsulation to the\nephemeral key", CT + TAG, GREY), ("encapsulation to the\nground's key", CT + TAG, GREY),
      ("satellite's NEW key and its next link", PK + HL + TAG, YELLOW)]
P3 = [("confirmation", TAG, GREY)]
packets = [("Packet 1", "ground → satellite", P1), ("Packet 2", "satellite → ground", P2), ("Packet 3", "ground → satellite", P3)]
grey_total = sum(b for _, _, segs in packets for _, b, c in segs if c == GREY) + 3 * FRAME
all_total = sum(b for _, _, segs in packets for _, b, _ in segs) + 3 * FRAME
assert (grey_total, all_total) == (PLAIN, UPDATE), (grey_total, all_total, PLAIN, UPDATE)

fig = plt.figure(figsize=(13, 7.6), dpi=200)
top = fig.add_axes([0.0, 0.70, 1.0, 0.27]); top.set_xlim(0, 100); top.set_ylim(0, 27); top.axis("off")
ax = fig.add_axes([0.13, 0.13, 0.70, 0.46])

# ---------------------------------------------------------------- when: three moments
top.text(0, 25.6, "When the chain is used", fontsize=12, weight="bold", color=INK, va="center")
moments = [("Before launch, once", "The ground builds the chain of future keys.\nThe satellite is loaded with the first link.", "no radio link involved", "white", LINE),
           ("Every pass", "Triple-KEM handshake, as published.\nThe chain is not touched.", f"{PLAIN:,} B  →  session keys", "#f1f1f1", GREY),
           ("A pass in which the ground rotates its key", "The SAME three packets also carry the update.\nNo extra exchange, only extra bytes.",
            f"{UPDATE:,} B  →  session keys + new key installed", "#eaf2fc", BLUE)]
x, widths = 0, [27, 27, 40]
for (title, text, result, face, edge), w in zip(moments, widths):
    top.add_patch(FancyBboxPatch((x, 2), w, 19.5, boxstyle="round,pad=0,rounding_size=0.8", fc=face, ec=edge, lw=1.3))
    top.text(x + 1.4, 18.2, title, fontsize=10.5, weight="bold", color=INK, va="center")
    top.text(x + 1.4, 11.7, text, fontsize=9.3, color=INK, va="center", linespacing=1.4)
    top.text(x + 1.4, 4.9, result, fontsize=9.3, color=INK2, va="center")
    if x + w < 99:
        top.annotate("", xy=(x + w + 2.6, 11.7), xytext=(x + w + 0.4, 11.7), arrowprops=dict(arrowstyle="-|>", color=INK2, lw=1.3, mutation_scale=12))
    x += w + 3

# ---------------------------------------------------------------- what: the three packets, to scale
fig.text(0.0, 0.635, "What the update adds to each packet (to scale)", fontsize=12, weight="bold", color=INK, va="center")
ys = [4.0, 2.2, 0.45]
BH = 0.36                                        # half height of a packet bar
for (name, direction, segs), y in zip(packets, ys):
    x0 = 0
    for label, b, col in segs:
        ax.add_patch(Rectangle((x0, y - BH), b, 2 * BH, fc=col, ec="white", lw=2, zorder=3))
        if b > 600:
            ax.text(x0 + b / 2, y, label, ha="center", va="center", fontsize=8.6, zorder=4, linespacing=1.25,
                    color="white" if col == BLUE else INK, weight="bold" if col != GREY else "normal")
        x0 += b
    total = x0 + FRAME
    grey = sum(b for _, b, c in segs if c == GREY) + FRAME
    note = f"{total:,} B" + (f"  ({grey:,} B without the update)" if total != grey else "  confirmation (unchanged)")
    ax.text(x0 + 60, y, note, va="center", fontsize=9, color=INK)
    ax.text(-90, y + 0.14, name, ha="right", va="center", fontsize=10.5, weight="bold", color=INK)
    ax.text(-90, y - 0.2, direction, ha="right", va="center", fontsize=8.8, color=INK2)
# the one segment too small to hold text, and what happens on board after each packet
end1 = sum(b for _, b, _ in P1)
ax.annotate("next link (48 B)", xy=(end1 - HL / 2, ys[0] + BH), xytext=(end1 - 330, ys[0] + BH + 0.33), fontsize=8.6, color=INK,
            arrowprops=dict(arrowstyle="-", color=INK2, lw=0.8))
NOTE = dict(fontsize=8.8, color=INK2, va="center")
ax.text(0, ys[0] - BH - 0.3, "on board: does the new key open the stored link?  If not, the satellite refuses and keeps everything.", **NOTE)
seg2 = CT + TAG
ax.annotate("", xy=(seg2 + 120, ys[1] - BH), xytext=(seg2 + 120, ys[1] - BH - 0.2), arrowprops=dict(arrowstyle="-|>", color=BLUE, lw=1.1, mutation_scale=9))
ax.text(seg2, ys[1] - BH - 0.34, "in an update this is encapsulated to the NEW ground key, so only its owner can compute packet 3", **NOTE)
ax.text(0, ys[2] - BH - 0.3, "on board, when it arrives: install the new key, store the next link, forget the old one.", **NOTE)

ax.set_xlim(0, 4300); ax.set_ylim(-0.5, 5.0)
ax.set_yticks([]); ax.set_xlabel("bytes in the packet", color=INK2, fontsize=9.5)
ax.set_xticks([0, 1000, 2000, 3000, 4000], ["0", "1,000", "2,000", "3,000", "4,000"])
ax.tick_params(colors=INK2, labelsize=9)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(LINE)
handles = [Rectangle((0, 0), 1, 1, fc=c) for c in (GREY, BLUE, YELLOW)]
fig.legend(handles, ["Triple-KEM as published", "added by the chain: the ground's new key", "added by the chain: the satellite's own new key"],
           frameon=False, fontsize=9, ncol=3, loc="lower left", bbox_to_anchor=(0.0, 0.025), labelcolor=INK)
fig.text(0.0, 0.005, f"NIST category 3 (ML-KEM-768 + X25519, SHA-384). Totals include {FRAME} B of local framing per packet (not drawn): "
         f"{PLAIN:,} B for the handshake alone, {UPDATE:,} B with the update, as measured by our implementation.", fontsize=7.4, color=INK2, va="bottom")
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"inside_handshake.{e}"), bbox_inches="tight", pad_inches=0.08)
