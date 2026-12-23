#!/bin/sh
# Runs every Tamarin model and writes <model>_output.txt next to it, then prints each summary.
# Usage: sh run_tamarin.sh            (all models)
#        sh run_tamarin.sh evict      (only models whose name contains "evict")
# Needs tamarin-prover and maude on the PATH. The oracle scripts must be executable.
HERE=$(cd "$(dirname "$0")" && pwd)
chmod +x "$HERE"/*/oracle_*.py 2>/dev/null
MODELS="attacks/triplekem_update attacks/a_prerotation_update_commit attacks/control_no_hash_check n_updates/hashchain_anyn n_updates/hashchain_evict3 skip_and_signed/hashchain_skip skip_and_signed/hashchain_digest_skip skip_and_signed/signed_root agility/hashchain_agility2 n_updates/hashchain_devkey generic/kemtls_pdk_chain generic/kemtls_pdk_chain_twolinks generic/kemtls_pdk_chain_advance generic/kemtls_pdk_chain_fixed skip_and_signed/hashchain_lms_root agility/hashchain_agility2_twolinks epochs/hashchain_epochjump"
for m in $MODELS; do
  case "$m" in *"$1"*) ;; *) continue ;; esac
  dir="$HERE/$(dirname "$m")"; name=$(basename "$m")
  echo "=== $name"
  (cd "$dir" && tamarin-prover --prove "$name.spthy" > "${name}_output.txt" 2>&1)
  sed -n '/summary of summaries/,$p' "$dir/${name}_output.txt"
done
