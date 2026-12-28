# timing-bench

High-precision, zero-dependency C11 command-line utility for characterizing and comparing low-level timing profiles across **bare metal**, **hardware-virtualized VMs** (KVM/QEMU, VirtualBox, VMware), and **OS-level containers** (LXC, Docker, Podman).

> **Scope & Framing:** Built strictly for systems performance engineering, virtualization overhead modeling (VM-exit latency, vCPU preemption/steal, multi-clock drift), and reproducible systems laboratory benchmarking. It is not intended for anti-cheat circumvention, sandbox evasion, or adversarial fingerprinting.

## Platform Support

| OS | Architectures | Status | Implementation Details |
| --- | --- | --- | --- |
| **Linux** | `x86_64`, `aarch64` (+ monotonic fallback) | **Supported** | `sched_setaffinity`, `lfence; rdtsc` / `isb; cntvct_el0`, `cpuid` / `SIGILL`-guarded ARM64 sysregs, raw `SYS_getpid`, `cpufreq` governor telemetry, `/proc/self/exe` SHA-256 |
| **macOS** | `arm64` (Apple Silicon), `x86_64` | **Supported** | `cntvct_el0` / `rdtsc`, `SIGILL`-guarded EL0 sysreg fallback, `CLOCK_MONOTONIC_RAW`, `sysctlbyname` CPU model, `_NSGetExecutablePath` SHA-256; runs unpinned (`cpu_pinned_success: false`) |
| **Windows** | `x86_64`, `arm64` | **Planned (Phase 2)** | Platform abstraction seam in `src/platform.h` designed for `QueryPerformanceCounter`, `__rdtsc`/`__cpuid`, and `SetThreadAffinityMask` |

## Build & Test

Requires only a C11 compiler (`gcc >= 7` or `clang >= 6`) and standard system libraries (`libc`, `libm`, `pthread`). Zero third-party dependencies.

```bash
# Optimized release build
make

# Debug build with AddressSanitizer and UndefinedBehaviorSanitizer
make debug

# Unit tests + end-to-end JSON/CSV smoke test
make test

# Optional Linux static binary (single portable executable across distros)
make static
```

## Usage

```bash
./timing_bench \
  --samples 10000 \
  --warmup 2000 \
  --window 15 \
  --cpu 0 \
  --label bare_metal \
  --trial 1 \
  --csv results/bare_metal_trial1.csv \
  --json results/bare_metal_trial1.json
```

### CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--samples N` | `10000` | Sample count for Probe A (baseline) and Probe B (trap/syscall) |
| `--warmup N` | `2000` | Discarded warmup iterations per probe |
| `--window S` | `15` | Observation window in seconds for Probe C (jitter) and Probe D (clock drift) |
| `--cpu N` | `0` | Logical CPU core ID for `sched_setaffinity` (Linux; non-fatal if unavailable) |
| `--csv PATH` | disabled | Write raw long-format per-sample CSV (`8 MiB` userspace buffer) |
| `--json PATH` | `stdout` | Write structured JSON summary |
| `--label STR` | `unlabeled` | Environment descriptor tag (`bare_metal`, `kvm_vm`, `lxc`, `docker`, etc.) |
| `--trial N` | `1` | Trial index for multi-run aggregation |

## Measurement Probes

1. **Probe A (`probe_a_fast_baseline`):** Back-to-back serialized cycle-counter reads (`lfence; rdtsc` on `x86_64`, `isb; mrs cntvct_el0` on `aarch64`) interleaved with `clock_gettime(CLOCK_MONOTONIC_RAW)`. Establishes the measurement noise floor.
2. **Probe B (`probe_b_trap_overhead`):** Serialized instruction/register trap (`cpuid` leaf `0x0` on `x86_64`; `SIGILL`-guarded `midr_el1`/`ctr_el0`/`cntfrq_el0` on `aarch64`) paired with an un-cached OS syscall (`SYS_getpid` on Linux, `getpid` on macOS). Reports `median_ratio` and `p99_ratio` against Probe A.
3. **Probe C (`probe_c_scheduler_jitter`):** Continuous busy loop over `--window` seconds recording `max_gap_ns`, `worst_stall_offset_ms`, and stall counts crossing `10 µs`, `100 µs`, and `1 ms` thresholds.
4. **Probe D (`probe_d_clock_divergence`):** Parallel 1-second checkpoint sampling of `CLOCK_REALTIME`, `CLOCK_MONOTONIC_RAW`, and CPU cycles, reporting `estimated_tsc_ghz` and `rt_vs_mono_drift_ppm`.

## Experimental Classification Heuristic

Each JSON report includes an exploratory `experimental_heuristic` block combining three normalized signals ($w_{\text{trap}} = 0.50$, $w_{\text{jitter}} = 0.35$, $w_{\text{drift}} = 0.15$) into a score in `[0.0, 1.0]` and categorical hypothesis (`bare_metal_like`, `container_like`, `vm_like`, or `inconclusive` when signals contradict). It is intended strictly as an analytical aid; heavily loaded or thermally throttled bare-metal hosts can exhibit elevated jitter.

## Reproducible Lab Methodology

For controlled comparisons on identical physical hardware:

1. **Compile once, verify everywhere:** Build a single binary (using the lowest target glibc or `-static` on Linux), verify its `binary_sha256` field across runs, and execute that exact binary on bare metal, inside containers (LXC/Docker/Podman), and inside VMs (KVM/QEMU).
2. **Control frequency & load:** On Linux bare metal, lock the CPU governor to `performance` where possible, run on AC power, and minimize background workloads.
3. **Replicate & visualize:** Collect at least 5 trials per environment and render comparative ECDFs with the standalone plotting script:

```bash
python3 scripts/plot_ecdf.py \
  --input bare_metal=results/bare_metal_trial1.csv \
  --input container=results/container_trial1.csv \
  --input kvm_vm=results/kvm_vm_trial1.csv \
  --probe probe_b_trap \
  --out ecdf_probe_b_trap.png
```

## License

[MIT](LICENSE)
