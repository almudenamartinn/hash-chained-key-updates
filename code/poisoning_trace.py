"""Sequence diagram of the Tamarin counterexample to one-step pre-rotation (18 steps).
Source: JUSTIFICACION/8_comprobaciones_extra/a_prerotation_update_commit_output.txt,
lemma commitments_honest_one_install: falsified - found trace (18 steps).
Steps 1-6 follow the trace; step 7 is the consequence (the poisoned commitment lets the
attacker's key through at the next update) and is not part of the 18-step trace.
"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

GS, AT, SAT = 0.12, 0.5, 0.88
RED, BLUE, GREY = "#c4231a", "#1240e0", "0.45"
fig, ax = plt.subplots(figsize=(10, 7.6), dpi=200)
ax.set_xlim(0, 1); ax.set_ylim(-0.06, 1); ax.axis("off")

for x, name, c in [(GS, "Ground station", BLUE), (AT, "Attacker", RED), (SAT, "Satellite", "black")]:
    ax.text(x, 0.975, name, ha="center", fontsize=12, weight="bold", color=c)
    ax.plot([x, x], [0.04, 0.955], color=c, lw=1, ls=(0, (4, 4)), alpha=0.5)

def box(x, y, text, c="black", w=0.3, fc="white"):
    ax.text(x, y, text, ha="center", va="center", fontsize=8.8, color=c,
            bbox=dict(boxstyle="round,pad=0.35", fc=fc, ec=c, lw=1))

def arrow(x0, x1, y, text, c="black", ls="-", above=True):
    ax.annotate("", xy=(x1, y), xytext=(x0, y),
                arrowprops=dict(arrowstyle="-|>", color=c, lw=1.4, ls=ls, mutation_scale=12))
    ax.text((x0 + x1) / 2, y + (0.014 if above else -0.024), text, ha="center", fontsize=8.6, color=c)

def step(y, n, c=RED):
    ax.text(0.015, y, str(n), ha="center", va="center", fontsize=9, color="white", weight="bold",
            bbox=dict(boxstyle="circle,pad=0.25", fc=c, ec=c))

# 0 launch
step(0.915, 0, GREY)
box(GS, 0.915, "holds sk₀;  sk₁ kept offline", w=0.2)
box(SAT, 0.915, "stores pk₀ and H(pk₁)", w=0.2)
# 1 honest update interrupted
step(0.835, 1, BLUE)
arrow(GS + 0.01, SAT - 0.09, 0.835, "honest update: pk₁ ‖ H(pk₂)", BLUE)
ax.text(SAT - 0.075, 0.835, "✕", color=BLUE, fontsize=14, ha="center", va="center")
box(GS, 0.775, "switches to sk₁  (sk₁ is now current)", BLUE)
box(SAT, 0.775, "has not installed pk₁\n(e.g. last packet lost at end of pass)", "black")
# 2 leak
step(0.695, 2)
arrow(GS + 0.01, AT - 0.01, 0.695, "leak: sk₁ (current) + psk", RED, ls="--")
# 3 attacker's packet 1
step(0.615, 3)
arrow(AT + 0.01, SAT - 0.01, 0.615, "packet 1:  encaps(z, pk_sat) ‖ Enc_{psk,z}( pk₁ ‖ x )", RED)
ax.text((AT + SAT) / 2, 0.585, "honest pk₁, but x = attacker's own commitment", ha="center", fontsize=8, color=RED, style="italic")
# 4 satellite accepts
step(0.515, 4, GREY)
box(SAT, 0.515, "H(pk₁) = stored commitment  ✓", "black")
arrow(SAT - 0.01, AT + 0.01, 0.455, "packet 2:  encaps(k₃, pk₁)", "black")
# 5 attacker opens with sk1
step(0.385, 5)
box(AT, 0.385, "decapsulates with leaked sk₁ → k₃\ncomputes the confirmation MAC", RED)
arrow(AT + 0.01, SAT - 0.01, 0.315, "packet 3:  MAC(k_c)", RED)
# 6 poisoned state
step(0.235, 6)
box(SAT, 0.235, "installs pk₁ (honest key)\nstores x as next commitment  ✗", RED, fc="#fdecea")
# 7 consequence
step(0.12, 7, GREY)
arrow(AT + 0.01, SAT - 0.01, 0.12, "next update:  pk_X with H(pk_X) = x", RED, ls=":")
box(SAT, 0.068, "accepts the attacker's key: hijack", RED, fc="#fdecea")
ax.text(0.015, -0.045,
        "Tamarin, one-step pre-rotation model (a_prerotation_update_commit): commitments_honest_one_install falsified in 18 proof steps; the trace found is steps 0–6.\n"
        "Step 7 is the consequence at the next update (argued from the trace, not a separate Tamarin run). Leaks used: the psk and the ground station's current key sk₁ only; no offline key leaks.",
        fontsize=7, color=GREY)
fig.suptitle("One-step pre-rotation can be poisoned when a rotation is interrupted", x=0.02, ha="left", fontsize=13, y=1.0)
fig.tight_layout()
for ext in ("png", "pdf"):
    fig.savefig(f"poisoning_trace.{ext}", bbox_inches="tight")
