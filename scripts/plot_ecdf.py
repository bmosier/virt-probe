#!/usr/bin/env python3
"""
plot_ecdf.py — Render empirical cumulative distribution functions (ECDFs)
comparing raw per-sample CSV telemetry emitted by timing_bench across
Bare Metal, LXC/Container, and KVM/QEMU VM environments.

Example:
    python3 scripts/plot_ecdf.py \
        --input bare_metal=results/bare_metal_trial1.csv \
        --input ubuntu_lxc=results/ubuntu_lxc_trial1.csv \
        --input ubuntu_vm=results/ubuntu_vm_trial1.csv \
        --probe probe_b_trap \
        --out ecdf_probe_b_trap.png
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


def load_probe_deltas(csv_path: Path, probe: str) -> np.ndarray:
    values: list[float] = []
    with csv_path.open("r", newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            if row.get("probe") == probe:
                values.append(float(row["delta_ns"]))
    if not values:
        raise ValueError(f"No rows found for probe '{probe}' in {csv_path}")
    return np.sort(np.asarray(values, dtype=np.float64))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Plot comparative ECDFs from timing_bench CSV logs."
    )
    parser.add_argument(
        "--input",
        action="append",
        required=True,
        help="Input spec as LABEL=PATH (repeatable for multiple environments).",
    )
    parser.add_argument(
        "--probe",
        default="probe_b_trap",
        choices=[
            "probe_a_tsc",
            "probe_a_clock",
            "probe_b_trap",
            "probe_b_notrap",
            "probe_b_syscall",
            "probe_c_jitter",
            "probe_e_page_fault",
        ],
        help="Probe series to plot (default: probe_b_trap).",
    )
    parser.add_argument(
        "--out",
        default="ecdf_comparison.png",
        help="Output image file path (default: ecdf_comparison.png).",
    )
    parser.add_argument(
        "--log-x",
        action="store_true",
        default=True,
        help="Use logarithmic X axis (default: enabled).",
    )
    parser.add_argument(
        "--linear-x",
        action="store_false",
        dest="log_x",
        help="Use linear X axis.",
    )
    parser.add_argument(
        "--title",
        default=None,
        help="Optional custom plot title.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    fig, ax = plt.subplots(figsize=(9.5, 5.5), dpi=150)

    for spec in args.input:
        if "=" not in spec:
            print(f"error: --input must be LABEL=PATH, got: {spec}", file=sys.stderr)
            return 2
        label, path_str = spec.split("=", 1)
        data = load_probe_deltas(Path(path_str), args.probe)
        y = np.arange(1, data.size + 1, dtype=np.float64) / float(data.size)
        p50 = float(np.percentile(data, 50))
        p99 = float(np.percentile(data, 99))
        ax.step(
            data,
            y,
            where="post",
            linewidth=1.8,
            label=f"{label} (p50={p50:.1f} ns, p99={p99:.1f} ns, n={data.size})",
        )

    if args.log_x:
        ax.set_xscale("log")

    ax.set_xlabel("Measured Latency (ns)")
    ax.set_ylabel("Empirical CDF (Fraction of Samples)")
    ax.set_ylim(0.0, 1.02)
    ax.grid(True, which="both", linestyle="--", alpha=0.35)
    ax.set_title(args.title or f"Timing Characterization ECDF — {args.probe}")
    ax.legend(loc="lower right", frameon=True, fontsize=8.5)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(out_path)
    print(f"Saved ECDF plot to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
