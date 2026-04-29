#!/usr/bin/env gnuplot
#
# Plot a single issuance function: mean + CI band vs n
#
# Usage:
#   gnuplot -e "IN='bench_gnuplot/gen_req.dat'; OUT='bench_gnuplot/gen_req_ci.svg'; TITLE='gen_req'" scripts/gnuplot/issued_ci.gp
#

if (!exists("IN"))    IN="bench_gnuplot/gen_req.dat"
if (!exists("OUT"))   OUT="bench_gnuplot/gen_req_ci.svg"
if (!exists("TITLE")) TITLE="gen_req"

# Font configuration (override via -e "FONTSIZE=18; FONTFACE='Helvetica'")
if (!exists("FONTSIZE")) FONTSIZE=16
if (!exists("FONTFACE")) FONTFACE="Helvetica"

# Select terminal explicitly via TERM=png|svg (default svg).
if (!exists("TERM")) TERM="svg"
if (TERM eq "png") {
    set terminal pngcairo size 900,500 enhanced font sprintf("%s,%d", FONTFACE, FONTSIZE)
} else {
    set terminal svg size 900,500 enhanced fname FONTFACE fsize FONTSIZE
}
set output OUT

set title sprintf("%s: time vs issued attributes (mean ± 95%% CI)", TITLE) noenhanced
set xlabel "issued attributes per credential (n)"
set ylabel "time (ms)"

set grid
set key left top
set bmargin 6
set xtics scale 0.75

# Auto-thin dense x tic labels to avoid overlap on large n ranges.
# You can override by passing -e "XTIC_STEP=..."
stats IN using 1 nooutput
has_points = exists("STATS_max")

if (!exists("XTIC_STEP")) {
    if (has_points) {
        max_n = STATS_max
        XTIC_STEP = (max_n <= 20) ? 1 : (max_n <= 50) ? 2 : (max_n <= 120) ? 5 : 10
    } else {
        XTIC_STEP = 1
    }
}
set xtics XTIC_STEP
if (XTIC_STEP > 1) { set xtics rotate by 45 right }

# Columns: n mean_s ci_lo_s ci_hi_s
# Convert seconds -> milliseconds for plotting.
if (has_points) {
    plot IN using 1:($3*1000):($4*1000) with filledcurves fc rgb "#cfe8ff" fs solid 0.8 title "95% CI", \
         IN using 1:($2*1000) with linespoints lw 2 lc rgb "#0072b2" pt 7 title "mean"
} else {
    # Empty input: emit an empty plot instead of failing.
    set xrange [0:1]
    set yrange [0:1]
    plot 0 notitle
}

