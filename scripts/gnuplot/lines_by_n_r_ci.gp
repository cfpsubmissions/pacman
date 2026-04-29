#!/usr/bin/env gnuplot
#
# Family of lines: for each fixed n, plot time vs r with CI band.
#
# Usage:
#   gnuplot -e "IN='bench_gnuplot/present_ci.dat'; OUT='bench_gnuplot/present_lines_by_n.svg'; TITLE='present'" scripts/gnuplot/lines_by_n_r_ci.gp
#

if (!exists("IN"))    IN="bench_gnuplot/present_ci.dat"
if (!exists("OUT"))   OUT="bench_gnuplot/present_lines_by_n.svg"
if (!exists("TITLE")) TITLE="present"

# Font configuration (override via -e "FONTSIZE=18; FONTFACE='Helvetica'")
if (!exists("FONTSIZE")) FONTSIZE=16
if (!exists("FONTFACE")) FONTFACE="Helvetica"

# Select terminal explicitly via TERM=png|svg (default svg).
if (!exists("TERM")) TERM="svg"
if (TERM eq "png") {
    set terminal pngcairo size 950,550 enhanced font sprintf("%s,%d", FONTFACE, FONTSIZE)
} else {
    set terminal svg size 950,550 enhanced fname FONTFACE fsize FONTSIZE
}
set output OUT

set title sprintf("%s: time vs disclosed attributes (per n)", TITLE) noenhanced
set xlabel "disclosed attributes (r)"
set ylabel "time (ms)"
set grid
set key outside right
set bmargin 6
set xtics scale 0.75

# Data columns: n r mean_s ci_lo_s ci_hi_s
# Convert seconds -> milliseconds for plotting.
#
# We rely on the exporter inserting a blank line between each n block, so `index` splits data by n.

stats IN using 1 nooutput
if (exists("STATS_blocks")) {
    nblocks = STATS_blocks
} else {
    nblocks = 0
}
stats IN using 2 nooutput

# Auto-thin dense x tic labels to avoid overlap on large r ranges.
# You can override by passing -e "XTIC_STEP=..."
if (!exists("XTIC_STEP")) {
    if (exists("STATS_max")) {
        max_r = STATS_max
        XTIC_STEP = (max_r <= 20) ? 1 : (max_r <= 50) ? 2 : (max_r <= 120) ? 5 : 10
    } else {
        XTIC_STEP = 1
    }
}
set xtics XTIC_STEP
if (XTIC_STEP > 1) { set xtics rotate by 45 right }

set style fill transparent solid 0.20 noborder

if (nblocks > 0) {
    plot for [i=0:nblocks-1] IN index i using 2:($4*1000):($5*1000) with filledcurves notitle, \
         for [i=0:nblocks-1] IN index i using 2:($3*1000) with linespoints lw 2 pt 7 title sprintf("block %d", i)
} else {
    # Empty input: emit an empty plot instead of failing.
    plot NaN notitle
}

# NOTE: Blocks correspond to increasing `n` values (the exporter inserts blank lines between `n`).

