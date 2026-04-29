#!/usr/bin/env gnuplot
#
# Heatmap for 2D benchmark grid (n, r) -> time
#
# Usage:
#   gnuplot -e "IN='bench_gnuplot/present_heatmap.dat'; OUT='bench_gnuplot/present_heatmap.svg'; TITLE='present'" scripts/gnuplot/heatmap_nr.gp
#

if (!exists("IN"))    IN="bench_gnuplot/present_heatmap.dat"
if (!exists("OUT"))   OUT="bench_gnuplot/present_heatmap.svg"
if (!exists("TITLE")) TITLE="present"

# Font configuration (override via -e "FONTSIZE=18; FONTFACE='Helvetica'")
if (!exists("FONTSIZE")) FONTSIZE=16
if (!exists("FONTFACE")) FONTFACE="Helvetica"

# Select terminal explicitly via TERM=png|svg (default svg).
if (!exists("TERM")) TERM="svg"
if (TERM eq "png") {
    set terminal pngcairo size 900,650 enhanced font sprintf("%s,%d", FONTFACE, FONTSIZE)
} else {
    set terminal svg size 900,650 enhanced fname FONTFACE fsize FONTSIZE
}
set output OUT

set title sprintf("%s: time heatmap over (n,r)", TITLE) noenhanced
set xlabel "issued attributes (n)"
set ylabel "disclosed attributes (r)"
set cblabel "time (ms)"

set grid
set tics out
set bmargin 6
set xtics scale 0.75
# Auto-thin dense tic labels to avoid overlap for large grids.
# You can override by passing -e "XTIC_STEP=...; YTIC_STEP=..." to gnuplot.
if (!exists("XTIC_STEP") || !exists("YTIC_STEP")) {
    stats IN using 1 nooutput
    if (exists("STATS_max")) { max_n = STATS_max } else { max_n = 0 }
    stats IN using 2 nooutput
    if (exists("STATS_max")) { max_r = STATS_max } else { max_r = 0 }

    if (!exists("XTIC_STEP")) {
        XTIC_STEP = (max_n <= 20) ? 1 : (max_n <= 50) ? 2 : (max_n <= 120) ? 5 : 10
    }
    if (!exists("YTIC_STEP")) {
        YTIC_STEP = (max_r <= 20) ? 1 : (max_r <= 50) ? 2 : (max_r <= 120) ? 5 : 10
    }
}

set xtics XTIC_STEP
set ytics YTIC_STEP
# Rotate x labels a bit when dense.
if (XTIC_STEP > 1) { set xtics rotate by 45 right }
set view map
set size ratio -1

set pm3d map interpolate 0,0
set palette rgb 33,13,10

# Data columns: n r mean_s
# Convert seconds -> milliseconds for plotting.
splot IN using 1:2:($3*1000) notitle

