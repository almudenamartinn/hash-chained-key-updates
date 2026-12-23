#!/bin/sh
# Regenerates every number and figure of the paper from code/. Outputs go to results/.
# Usage: sh run_all.sh [python]    (default python3; needs requirements.txt; NIST level via PQ_SATLINK_LEVEL, default 3)
# Tamarin models: sh tamarin/run_tamarin.sh (needs tamarin-prover 1.12.0 and maude).
# Stops at the first script that fails.
set -e
PY=${1:-python3}
ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT/code"
export PQ_SATLINK_LEVEL=${PQ_SATLINK_LEVEL:-3} MPLBACKEND=Agg PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$ROOT/results"
run() {  # run <script>: output to results/out_<script>.txt and to the screen
    out="$ROOT/results/out_${1%.py}.txt"
    if $PY "$1" > "$out" 2>&1; then cat "$out"; else cat "$out"; echo "FAILED: $1"; exit 1; fi
}
# mission and passes (STF-1 over Wallops, GMAT report STF1_Wallops_contacts.txt)
run mission_analysis.py
# Triple-KEM, E2EQSS, link model; the chained update and its alternatives
run pq_satlink.py
run chained.py
run figures_proposal.py
run variants.py
run variants_figure.py
run combined.py
run comparison_tables.py
run merkle_vs_chain.py
run figure_merkle.py
# extensions (limits and remedies)
run test_keychain.py
run extensions.py
run figure_section5.py
run figure_extensions.py
run onboard_times.py
# other figures
run figure_scheme.py
run figure_limits_table.py
run figure_inside_handshake.py
run other_domains.py
run upke_fit.py
run figure_theft_and_fit.py
run poisoning_trace.py
# KEMTLS-PDK-style client/server over TCP (appendix) and device memory
run kemtls_pdk_demo.py
run device_memory.py
# the same cases against the built-in model and the GMAT passes
run compare_missions.py
# move what the scripts wrote next to themselves into results/
for f in *.png *.pdf *.json *.npy mission_analysis.txt results_L*.txt; do [ -e "$f" ] && mv "$f" "$ROOT/results/"; done
echo done
