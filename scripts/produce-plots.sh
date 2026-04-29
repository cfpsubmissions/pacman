#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT_DIR="bench_gnuplot"
CRIT_DIR="target/criterion"

if ! command -v gnuplot >/dev/null 2>&1; then
  echo "error: gnuplot not found in PATH" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 not found in PATH" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

python3 scripts/criterion_to_gnuplot.py --criterion-dir "$CRIT_DIR" --out-dir "$OUT_DIR" >/dev/null

has_data() {
  # Return success if file has at least one non-comment, non-empty row.
  awk 'NF && $1 !~ /^#/ { found=1; exit } END { exit(found ? 0 : 1) }' "$1"
}

has_multiple_r_values() {
  # Return success if file has >1 distinct r values (2nd column).
  # Ignores blank lines and comment lines.
  awk '
    $1 ~ /^#/ { next }
    NF < 2 { next }
    {
      r=$2
      if (!(r in seen)) {
        seen[r]=1
        cnt++
        if (cnt > 1) exit 0
      }
    }
    END { exit (cnt > 1 ? 0 : 1) }
  ' "$1"
}

gnuplot -e "TERM='png'; IN='$OUT_DIR/gen_req.dat';  OUT='$OUT_DIR/gen_req_ci.png';  TITLE='gen_req'"  scripts/gnuplot/issued_ci.gp
gnuplot -e "TERM='png'; IN='$OUT_DIR/issue.dat';    OUT='$OUT_DIR/issue_ci.png';    TITLE='issue'"    scripts/gnuplot/issued_ci.gp
gnuplot -e "TERM='png'; IN='$OUT_DIR/gen_cred.dat'; OUT='$OUT_DIR/gen_cred_ci.png'; TITLE='gen_cred'" scripts/gnuplot/issued_ci.gp

if has_multiple_r_values "$OUT_DIR/present_heatmap.dat"; then
  gnuplot -e "TERM='png'; IN='$OUT_DIR/present_heatmap.dat'; OUT='$OUT_DIR/present_heatmap.png'; TITLE='present'" scripts/gnuplot/heatmap_nr.gp
else
  echo "warn: $OUT_DIR/present_heatmap.dat has <=1 distinct r value; skipping present heatmap" >&2
fi
if has_multiple_r_values "$OUT_DIR/verify_heatmap.dat"; then
  gnuplot -e "TERM='png'; IN='$OUT_DIR/verify_heatmap.dat';  OUT='$OUT_DIR/verify_heatmap.png';  TITLE='verify'"  scripts/gnuplot/heatmap_nr.gp
else
  echo "warn: $OUT_DIR/verify_heatmap.dat has <=1 distinct r value; skipping verify heatmap" >&2
fi

if has_data "$OUT_DIR/present_r2.dat"; then
  gnuplot -e "TERM='png'; IN='$OUT_DIR/present_r2.dat'; OUT='$OUT_DIR/present_r2_ci.png'; TITLE='present (disclosed attributes set to 2)'" scripts/gnuplot/issued_ci.gp
else
  echo "warn: $OUT_DIR/present_r2.dat has no data; skipping present r=2 CI plot" >&2
fi
if has_data "$OUT_DIR/verify_r2.dat"; then
  gnuplot -e "TERM='png'; IN='$OUT_DIR/verify_r2.dat';  OUT='$OUT_DIR/verify_r2_ci.png';  TITLE='verify (disclosed attributes set to 2)'"  scripts/gnuplot/issued_ci.gp
else
  echo "warn: $OUT_DIR/verify_r2.dat has no data; skipping verify r=2 CI plot" >&2
fi

echo "Wrote PNG plots to $OUT_DIR/"

