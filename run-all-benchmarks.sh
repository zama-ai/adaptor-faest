#!/usr/bin/env bash
# Run both benchmark suites and collect their reports and comparison table.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${RESULTS_DIR:-$ROOT/results}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

echo "== adaptor-faest =="
"$ROOT/run-benchmarks.sh" "$OUT/adaptor-faest.csv" 2>&1 | tee "$OUT/adaptor-faest.log"
rm -rf "$OUT/criterion"
cp -r "$ROOT/target/criterion" "$OUT/criterion"

echo
echo "== baseline (Ciampi et al.) =="
cd "$ROOT/baseline/build"
python3 ../tools/bench_adaptor.py | tee "$OUT/baseline-table.tex"
cp bench_adaptor_output.txt "$OUT/baseline-bench_adaptor_output.txt"

# One row per scheme in the column order of the paper's comparison table.
# Empty cells are values that neither benchmark measures.
avg=$(grep -A1 '^average of last' "$OUT/baseline-bench_adaptor_output.txt" | tail -n1 || true)
if [[ -z "$avg" ]]; then
  echo "error: bench_adaptor did not produce an average row" >&2
  exit 1
fi
IFS=, read -r gen psign pver adapt ver ext psig_b asig_b <<<"$avg"
{
  echo "scheme,apk_B,ask_B,psig_B,asig_B,gen_ms,psign_ms,pver_ms,adapt_ms,ver_ms,ext_ms"
  echo "baseline,,,$psig_b,$asig_b,$gen,$psign,$pver,$adapt,$ver,$ext"
  for v in "FAEST128f:standard" "FAEST128f-instance-hiding:instance-hiding"; do
    awk -F, -v variant="${v%%:*}" -v name="${v#*:}" '
      $1 == variant { t[$2] = $3; s[$2] = $4 }
      END {
        printf "%s,%s,,%s,%s,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f\n", name,
          s["keygen"], s["pre_sign"], s["adapt"], t["keygen"], t["pre_sign"],
          t["pre_ver"], t["adapt"], t["ver"], t["ext"]
      }' "$OUT/adaptor-faest.csv"
  done
} > "$OUT/summary.csv"

echo
echo "== summary ($OUT/summary.csv) =="
column -s, -t "$OUT/summary.csv" 2>/dev/null || cat "$OUT/summary.csv"
