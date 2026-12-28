# timing-bench

Zero-dependency C11 **guest-side virtualization & container detection** and **low-level timing characterization** utility. Determines from inside a running Linux or macOS guest whether it is executing on **bare metal**, inside an **OS-level container** (LXC, Docker, Podman, Kubernetes), inside a **hardware-virtualized VM** (KVM/QEMU, VMware, VirtualBox, Hyper-V, Apple Virtualization), or inside a **nested container-in-VM** — and flags cross-layer contradictions when hypervisor or container markers are masked or stripped.

> **Scope & Framing:** Built for systems performance engineering, virtualization overhead modeling (VM-exit latency, EPT page-fault cost, vCPU steal, clock drift), environment introspection, and reproducible lab benchmarking.

## Four-Plane Detection Architecture

Single-signal detectors break easily: an unthrottled LXC executes `cpuid` natively just like bare metal, while a hardened VM can mask its CPUID hypervisor bit (`hidden=1`) or strip DMI strings. `timing-bench` fuses **four independent planes** across **two orthogonal axes** (`vm_confidence` × `container_confidence`):

| Plane | Signals Collected (Non-Root, Zero External Deps) | What It Catches |
| --- | --- | --- |
| **1. Microarchitectural Timing** | CPU-ramp warmup; Probe A (`lfence; rdtsc` / `cntvct_el0`); Probe B paired **`cpuid` vs `mfence`** differential + `SYS_getpid`; Probe C busy-loop stalls + `/proc/stat` steal ticks; Probe D `REALTIME`/`MONO_RAW` drift; Probe E `mmap`+touch+`munmap` EPT page-fault latency | Unconditional hypervisor VM-exits (~800–1200 ns vs ~45–65 ns native), even when CPUID & DMI are hidden |
| **2. Architectural Introspection** | `x86_64` CPUID leaf `1` (ECX bit 31 HV present), leaf `0x40000000` HV vendor (`KVMKVMKVM`, `VMwareVMware`, `Microsoft Hv`, etc.), `0x80000007` invariant TSC; macOS `sysctlbyname("kern.hv_vmm_present")` | Direct hypervisor presence & vendor identification |
| **3. Platform & Firmware Artifacts** | DMI/SMBIOS (`sys_vendor`, `product_name`, `bios_vendor`), paravirtual `clocksource` (`kvm-clock`, `xen`, `hyperv`), VirtIO devices, PCI vendor IDs (`0x1af4`, `0x1b36`, `0x15ad`, `0x80ee`, `0x1414`), block models, MAC OUIs, `cpufreq` & thermal zones, ARM devicetree | Virtualized hardware topology vs. physical platform hardware |
| **4. Kernel Isolation Invariants** | Linux compile-time initial namespace inodes (`PROC_*_INIT_INO`: `pid`, `uts`, `ipc`, `user`, `cgroup`), `/proc/self/uid_map` shifts, `/proc/*` `lxcfs` & `overlay` root mounts, `/run/systemd/container`, `/.dockerenv`, `/run/.containerenv`, cgroup paths, `present` vs `sched_getaffinity` CPU mismatch, `Seccomp` mode | Containers (including minimal OCI/LXC guests lacking `/run/systemd/container` or `/.dockerenv`) |

### Two-Axis 2×2 Classification & Contradiction Detection

| | Native Hardware (`vm < 0.55`) | Hypervisor VM (`vm >= 0.55`) |
| --- | --- | --- |
| **Host / Root OS (`container < 0.55`)** | `bare_metal` | `vm` |
| **Namespace-Isolated (`container >= 0.55`)** | `container` | `container_in_vm` |

Cross-layer contradiction flags emitted in `detection_verdict.anomalies`:
* `masked_hypervisor_cpuid` — strong VM-exit timing penalty on `cpuid` despite `hypervisor_present_bit == false`
* `spoofed_or_stripped_dmi` — strong architectural or VM-exit timing evidence despite non-VM DMI strings
* `hidden_container_markers` — kernel namespace isolation (`>= 3` non-init namespaces) with no runtime marker files
* `noisy_host_contradiction` — native trap latency paired with heavy scheduler stalls (loaded bare-metal host)

## Platform Support

| OS | Architectures | Status |
| --- | --- | --- |
| **Linux** | `x86_64`, `aarch64` (+ monotonic fallback) | **Full 4-plane support** |
| **macOS** | `arm64` (Apple Silicon), `x86_64` | **Supported** (`cntvct_el0`/`rdtsc`, `SIGILL`-guarded ARM64 sysregs, `kern.hv_vmm_present`, `hw.model`) |
| **Windows** | `x86_64`, `arm64` | **Planned (Phase 2)** — clean platform seam in `src/platform.h` |

## Build & Test

Requires only a C11 compiler (`gcc >= 7` or `clang >= 6`) and standard system libraries (`libc`, `libm`, `pthread`).

```bash
make          # Optimized release build (-O2 -Wall -Wextra -Wpedantic -std=c11)
make debug    # Debug build with ASan + UBSan
make test     # Unit tests (stats, SHA-256, 2x2 fusion, stealth anomalies) + smoke run
make static   # Optional Linux static binary
```

## Usage

```bash
./timing_bench \
  --samples 10000 \
  --warmup 2000 \
  --window 5 \
  --cpu auto \
  --summary \
  --label my_host \
  --csv results/my_host_trial1.csv \
  --json results/my_host_trial1.json
```

### CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--samples N` | `10000` | Sample count for Probe A and Probe B |
| `--warmup N` | `2000` | Discarded warmup iterations per probe |
| `--window S` | `15` | Observation window in seconds for Probe C and Probe D |
| `--cpu N\|auto` | `0` | Logical core ID or `auto` (first core allowed by cgroup cpuset) |
| `--csv PATH` | disabled | Write raw per-sample CSV (`8 MiB` userspace buffer) |
| `--json PATH` | `stdout` | Write structured JSON summary |
| `--summary` | off | Print concise one-line verdict summary to `stderr` |
| `--label STR` | `unlabeled` | Environment descriptor tag |
| `--trial N` | `1` | Trial index for multi-run aggregation |

## ECDF Plotting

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
