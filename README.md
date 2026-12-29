# timing-bench

Zero-dependency C11 **guest-side virtualization & container detection** and **low-level timing characterization** utility for **Linux**, **macOS**, and **Windows**.

Determines from inside a running guest whether it is executing on **bare metal**, inside an **OS-level container** (LXC, Docker, Podman, Kubernetes, Windows Server Containers), inside a **hardware-virtualized VM** (KVM/QEMU, VMware, VirtualBox, Hyper-V, Xen, Apple Virtualization), or inside a **nested container-in-VM** — and surfaces cross-layer contradictions when hypervisor or container indicators are masked or spoofed.

> **Scope & Framing:** Built for systems performance engineering, virtualization overhead modeling (VM-exit latency, multi-leaf CPUID profiling, EPT page-fault cost, vCPU steal, clock drift), environment introspection, and reproducible lab benchmarking.

## Four-Plane Detection Architecture

Single-signal detectors are brittle: unthrottled containers execute `cpuid` natively just like bare metal, while hardened VMs can mask CPUID (`kvm=off`, `-hypervisor`) or spoof DMI/SMBIOS strings. `timing-bench` fuses **four independent planes** across **two orthogonal axes** (`vm_confidence` × `container_confidence`):

| Plane | Signals Collected (Non-Root / Non-Admin, Zero External Deps) | What It Catches |
| --- | --- | --- |
| **1. Microarchitectural Timing** | 25 ms CPU-ramp warmup; Probe A (`lfence; rdtsc` / `cntvct_el0`); Probe B paired **`cpuid` vs `mfence`** differential + OS syscall; Probe C busy-loop stalls + `/proc/stat` steal ticks; Probe D `REALTIME`/`MONO_RAW` drift; Probe E `mmap`/`VirtualAlloc` page-fault burst; **Probe F multi-leaf `cpuid` (`0x0`, `0x1`, `0x40000000`, `0x80000000`) + `rdtsc`-exiting & VM-exit tiering** (`native_silicon` / `single_layer_vm_exit` / `nested_or_emulated_vm_exit`) | Physical VM-exit cost (~700–1200 ns vs ~20 ns native), nested/emulated virtualization (>2500 ns), and `rdtsc` exiting — even when CPUID and DMI are spoofed |
| **2. Architectural Introspection** | `x86_64` CPUID leaf `1` (ECX bit 31 HV present), leaf `0x40000000` HV vendor (`KVMKVMKVM`, `VMwareVMware`, `Microsoft Hv`, `XenVMMXenVMM`, `VBoxVBoxVBox`, `TCGTCGTCGTCG`), `0x80000007` invariant TSC; macOS `sysctlbyname("kern.hv_vmm_present")` | Direct hypervisor presence & vendor signature |
| **3. Platform, Firmware & Bus Artifacts** | Linux DMI/SMBIOS + Windows raw `GetSystemFirmwareTable('RSMB')`; **ACPI `WAET` table presence & FADT/DSDT OEM IDs** (Linux `/sys/firmware/acpi/tables` + Windows `EnumSystemFirmwareTables('ACPI')`); PCI device & **subsystem vendor IDs** (`0x1af4`, `0x1b36`, `0x15ad`, `0x80ee`, `0x1414`, `0x5853`), VirtIO devices, `/sys/firmware/qemu_fw_cfg`, paravirtual `clocksource` (`kvm-clock`, `xen`, `hyperv`), block models, MAC OUIs, `cpufreq`, thermal zones, Windows Hyper-V guest registry | Virtualized motherboard/chipset/ACPI artifacts that survive SMBIOS & CPUID spoofing |
| **4. Kernel Isolation Invariants** | Linux compile-time initial namespace inodes (`PROC_*_INIT_INO`: `pid`, `uts`, `ipc`, `user`, `cgroup`), `/proc/self/uid_map` shifts, `/proc/*` `lxcfs` & `overlay` root mounts, `/run/systemd/container`, `/.dockerenv`, `/run/.containerenv`, cgroup paths, `present` vs `sched_getaffinity` CPU mismatch, `Seccomp` mode; Windows container registry (`cexecsvc` / `ContainerType`) | Containers (including minimal OCI/LXC or privileged `unshare` containers lacking marker files) |

### Two-Axis 2×2 Classification & Contradiction Alerts

| | Native Hardware (`vm < 0.55`) | Hypervisor VM (`vm >= 0.55`) |
| --- | --- | --- |
| **Host / Root OS (`container < 0.55`)** | `bare_metal` | `vm` |
| **Namespace-Isolated (`container >= 0.55`)** | `container` | `container_in_vm` |

Cross-layer contradiction flags in `detection_verdict.anomalies`:
* `masked_hypervisor_cpuid` — strong VM-exit timing penalty despite absent CPUID HV bit or cleared vendor leaf (`kvm=off` / `-hypervisor`)
* `spoofed_or_stripped_dmi` — strong architectural or VM-exit evidence despite non-VM DMI/SMBIOS strings
* `rdtsc_exiting_suspected` — abnormally high `rdtsc` baseline (`>= 150 ns`) suggesting `rdtsc` interception or software emulation
* `hidden_container_markers` — kernel namespace isolation (`>= 3` non-init namespaces) with no runtime marker files
* `noisy_host_contradiction` — native trap latency paired with heavy scheduler stalls (loaded bare-metal host)

## Platform Support

| OS | Architectures | Toolchains Verified in CI |
| --- | --- | --- |
| **Linux** | `x86_64`, `aarch64` (+ monotonic fallback) | GCC, Clang (+ ASan/UBSan) |
| **macOS** | `arm64` (Apple Silicon), `x86_64` | Apple Clang (+ ASan/UBSan) |
| **Windows** | `x86_64` (+ ARM64 monotonic fallback) | MSVC (`cl /O2 /W4 /std:c11`), MinGW GCC |

## Build & Test

### Linux & macOS
```bash
make          # Optimized release build (-O2 -Wall -Wextra -Wpedantic -std=c11)
make debug    # Debug build with ASan + UBSan
make test     # Unit tests + end-to-end JSON/CSV smoke test
make static   # Optional Linux static binary
```

### Windows (MSVC Developer Command Prompt)
```cmd
cl /O2 /W4 /std:c11 /D_CRT_SECURE_NO_WARNINGS src\main.c src\platform.c src\env_probes.c src\probes.c src\stats.c src\sha256.c /Fe:timing_bench.exe advapi32.lib
```

### Windows (MinGW-w64 GCC)
```bash
gcc -O2 -std=c11 -Wall -Wextra -Wpedantic src/main.c src/platform.c src/env_probes.c src/probes.c src/stats.c src/sha256.c -o timing_bench.exe -lm -ladvapi32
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
| `--cpu N\|auto` | `0` | Logical core ID or `auto` (first allowed core) |
| `--csv PATH` | disabled | Write raw per-sample CSV (`8 MiB` userspace buffer) |
| `--json PATH` | `stdout` | Write structured JSON summary |
| `--summary` | off | Print concise one-line verdict summary to `stderr` |
| `--label STR` | `unlabeled` | Environment descriptor tag |
| `--trial N` | `1` | Trial index for multi-run aggregation |

## License

[MIT](LICENSE)
