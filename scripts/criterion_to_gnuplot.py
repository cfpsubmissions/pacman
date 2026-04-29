#!/usr/bin/env python3
"""
Convert Criterion outputs under `target/criterion/` to Gnuplot-friendly `.dat` files.

This script reads `**/new/estimates.json` and exports:
  - `gen_req.dat`, `issue.dat`, `gen_cred.dat`: columns `n mean_s lo_s hi_s`
  - `present_heatmap.dat`, `verify_heatmap.dat`: columns `n r mean_s`
  - `present_ci.dat`, `verify_ci.dat`: columns `n r mean_s lo_s hi_s`

Units:
  Criterion stores times in nanoseconds in `estimates.json` for the default measurement.
  We convert to seconds by multiplying by 1e-9.
"""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple

NS_TO_S = 1e-9


@dataclass(frozen=True)
class Estimate:
    mean: float
    lo: float
    hi: float

    @staticmethod
    def from_estimates_json(path: str) -> "Estimate":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        mean = float(data["mean"]["point_estimate"]) * NS_TO_S
        lo = float(data["mean"]["confidence_interval"]["lower_bound"]) * NS_TO_S
        hi = float(data["mean"]["confidence_interval"]["upper_bound"]) * NS_TO_S
        return Estimate(mean=mean, lo=lo, hi=hi)


def _walk_new_estimates(criterion_dir: str) -> Iterable[str]:
    for root, _dirs, files in os.walk(criterion_dir):
        if "estimates.json" not in files:
            continue
        # We only care about the "new" run (Criterion stores "base" and "new").
        if os.path.basename(root) != "new":
            continue
        yield os.path.join(root, "estimates.json")


def _bench_kind_from_path(parts: list[str]) -> Optional[str]:
    # Example parts:
    #   target/criterion/core_bbs_nizk_gen_req/3/new/estimates.json
    #   target/criterion/core_bbs_nizk_present/n_r/3_2/new/estimates.json
    #
    # We key off the directory directly under `target/criterion/`.
    if "criterion" not in parts:
        return None
    i = parts.index("criterion")
    if i + 1 >= len(parts):
        return None
    return parts[i + 1]


def _parse_n_only(parts: list[str]) -> Optional[int]:
    # .../<kind>/<n>/new/estimates.json
    if len(parts) < 4 or parts[-2] != "new" or parts[-1] != "estimates.json":
        return None
    n_str = parts[-3]
    try:
        return int(n_str)
    except ValueError:
        return None


def _parse_n_r(parts: list[str]) -> Optional[Tuple[int, int]]:
    # .../<kind>/n_r/<n>_<r>/new/estimates.json
    # Example: ["core_bbs_nizk_present", "n_r", "3_2", "new", "estimates.json"]
    if len(parts) < 5 or parts[-2] != "new" or parts[-1] != "estimates.json":
        return None
    if parts[-4] != "n_r":
        return None
    nr = parts[-3]
    if "_" not in nr:
        return None
    n_str, r_str = nr.split("_", 1)
    try:
        return int(n_str), int(r_str)
    except ValueError:
        return None


def _write_dat(path: str, header: str, rows: Iterable[str]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(header.rstrip() + "\n")
        for line in rows:
            f.write(line.rstrip() + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--criterion-dir",
        default=os.path.join("target", "criterion"),
        help="Path to Criterion output dir (default: target/criterion).",
    )
    ap.add_argument(
        "--out-dir",
        default=os.path.join("bench_gnuplot"),
        help="Output directory for .dat files (default: bench_gnuplot).",
    )
    ap.add_argument(
        "--fixed-r",
        type=int,
        default=2,
        help="For present/verify, additionally export mean±CI vs n for this fixed disclosed-attributes count r (default: 2).",
    )
    args = ap.parse_args()

    criterion_dir = os.path.abspath(args.criterion_dir)
    out_dir = os.path.abspath(args.out_dir)
    fixed_r = int(args.fixed_r)

    gen_req: dict[int, Estimate] = {}
    issue: dict[int, Estimate] = {}
    gen_cred: dict[int, Estimate] = {}
    present: dict[Tuple[int, int], Estimate] = {}
    verify: dict[Tuple[int, int], Estimate] = {}

    for est_path in _walk_new_estimates(criterion_dir):
        rel = os.path.relpath(est_path, criterion_dir)
        parts = rel.split(os.sep)
        kind = _bench_kind_from_path(["criterion"] + parts)  # shim to reuse parser
        if kind is None:
            continue

        est = Estimate.from_estimates_json(est_path)

        if kind == "core_bbs_nizk_gen_req":
            n = _parse_n_only(parts)
            if n is not None:
                gen_req[n] = est
        elif kind == "core_bbs_nizk_issue":
            n = _parse_n_only(parts)
            if n is not None:
                issue[n] = est
        elif kind == "core_bbs_nizk_gen_cred":
            n = _parse_n_only(parts)
            if n is not None:
                gen_cred[n] = est
        elif kind == "core_bbs_nizk_present":
            nr = _parse_n_r(parts)
            if nr is not None:
                present[nr] = est
        elif kind == "core_bbs_nizk_verify":
            nr = _parse_n_r(parts)
            if nr is not None:
                verify[nr] = est

    def rows_n_only(m: dict[int, Estimate]) -> Iterable[str]:
        for n in sorted(m):
            e = m[n]
            yield f"{n} {e.mean:.12g} {e.lo:.12g} {e.hi:.12g}"

    def rows_heatmap(m: dict[Tuple[int, int], Estimate]) -> Iterable[str]:
        # Sort by (n, r). Gnuplot heatmaps often want blank lines between x-blocks.
        last_n: Optional[int] = None
        for (n, r) in sorted(m):
            if last_n is not None and n != last_n:
                yield ""
            last_n = n
            e = m[(n, r)]
            yield f"{n} {r} {e.mean:.12g}"

    def rows_ci_grid(m: dict[Tuple[int, int], Estimate]) -> Iterable[str]:
        last_n: Optional[int] = None
        for (n, r) in sorted(m):
            if last_n is not None and n != last_n:
                yield ""
            last_n = n
            e = m[(n, r)]
            yield f"{n} {r} {e.mean:.12g} {e.lo:.12g} {e.hi:.12g}"

    def rows_fixed_r_vs_n(m: dict[Tuple[int, int], Estimate], r_fixed: int) -> Iterable[str]:
        """
        Export a fixed-r slice as `n mean lo hi`.

        For n values where (n, r_fixed) is undefined (e.g. r_fixed > n), emit `NaN` rows so
        downstream plots can still show the full n range starting at 1.
        """
        if not m:
            return
        max_n = max(n for (n, _r) in m.keys())
        for n in range(1, max_n + 1):
            e = m.get((n, r_fixed))
            if e is None:
                yield f"{n} NaN NaN NaN"
            else:
                yield f"{n} {e.mean:.12g} {e.lo:.12g} {e.hi:.12g}"

    _write_dat(
        os.path.join(out_dir, "gen_req.dat"),
        "# n mean_s ci_lo_s ci_hi_s",
        rows_n_only(gen_req),
    )
    _write_dat(
        os.path.join(out_dir, "issue.dat"),
        "# n mean_s ci_lo_s ci_hi_s",
        rows_n_only(issue),
    )
    _write_dat(
        os.path.join(out_dir, "gen_cred.dat"),
        "# n mean_s ci_lo_s ci_hi_s",
        rows_n_only(gen_cred),
    )

    _write_dat(
        os.path.join(out_dir, "present_heatmap.dat"),
        "# n r mean_s",
        rows_heatmap(present),
    )
    _write_dat(
        os.path.join(out_dir, "verify_heatmap.dat"),
        "# n r mean_s",
        rows_heatmap(verify),
    )
    _write_dat(
        os.path.join(out_dir, "present_ci.dat"),
        "# n r mean_s ci_lo_s ci_hi_s",
        rows_ci_grid(present),
    )
    _write_dat(
        os.path.join(out_dir, "verify_ci.dat"),
        "# n r mean_s ci_lo_s ci_hi_s",
        rows_ci_grid(verify),
    )

    # Convenience exports: fix r (disclosed attrs) and plot vs n, same shape as gen_req/issue `.dat`.
    _write_dat(
        os.path.join(out_dir, f"present_r{fixed_r}.dat"),
        "# n mean_s ci_lo_s ci_hi_s",
        rows_fixed_r_vs_n(present, fixed_r),
    )
    _write_dat(
        os.path.join(out_dir, f"verify_r{fixed_r}.dat"),
        "# n mean_s ci_lo_s ci_hi_s",
        rows_fixed_r_vs_n(verify, fixed_r),
    )

    print(f"Wrote Gnuplot .dat files to: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

