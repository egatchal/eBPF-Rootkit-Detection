# Thin wrapper over ./reproduce.sh for `make` users (Linux/macOS/WSL).
# On Windows without make, call ./reproduce.sh directly from Git-Bash.
# Every recipe runs in Docker; see REPRODUCE.md.

SHELL := /usr/bin/env bash

.PHONY: help figures fig1 fig2 fig3 fig4 fig5 fig6 fig7 attack-labels demo \
        measure ebpfkit-baseline rootkit-baselines all

help:              ; ./reproduce.sh help
figures:           ; ./reproduce.sh figures
fig1:              ; ./reproduce.sh fig1
fig2:              ; ./reproduce.sh fig2
fig3:              ; ./reproduce.sh fig3
fig4:              ; ./reproduce.sh fig4
fig5:              ; ./reproduce.sh fig5
fig6:              ; ./reproduce.sh fig6
fig7:              ; ./reproduce.sh fig7
attack-labels:     ; ./reproduce.sh attack-labels
demo:              ; ./reproduce.sh demo
measure:           ; ./reproduce.sh measure
ebpfkit-baseline:  ; ./reproduce.sh ebpfkit-baseline
rootkit-baselines: ; ./reproduce.sh rootkit-baselines
all:               ; ./reproduce.sh all
