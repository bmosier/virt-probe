#ifndef TIMING_BENCH_PLATFORM_H
#define TIMING_BENCH_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TIMING_BENCH_VERSION "3.0.0"

typedef struct {
    char os_name[64];
    char kernel_version[128];
    char cpu_model[256];
    char architecture[65];
    char compiler[128];
    char scaling_governor[64];
    char binary_sha256[65];
    char trap_mechanism[64];
    char notrap_mechanism[64];
    char cycle_counter_source[64];
    int pinned_cpu;
    bool cpu_pinned_success;
    bool cycle_counter_fallback;
    bool trap_sigill_encountered;
} platform_meta_t;

typedef struct {
    bool cpuid_supported;
    bool hypervisor_present_bit;
    bool invariant_tsc;
    char hypervisor_vendor[32];
    bool macos_hv_vmm_present;
} platform_arch_info_t;

/* Monotonic raw clock in nanoseconds (never adjusted by NTP slewing). */
uint64_t platform_now_mono_raw_ns(void);

/* Wall-clock realtime in nanoseconds. */
uint64_t platform_now_realtime_ns(void);

/* Serialized hardware cycle counter (or monotonic fallback). */
uint64_t platform_read_cycles(void);

/* Returns true if platform_read_cycles() falls back to OS monotonic clock. */
bool platform_uses_cycle_fallback(void);

/* Sleep for the requested number of milliseconds. */
void platform_sleep_ms(uint32_t ms);

/* Short busy compute ramp to wake CPU frequency scaling before latency probes. */
void platform_cpu_ramp(uint32_t ms);

/* Attempt to pin calling thread to logical CPU *core_id (-1 = first allowed core).
 * Updates *core_id to the pinned core on success. Returns true on success. */
bool platform_pin_cpu(int *core_id);

/* Initialize trap mechanism (on ARM64 tests EL0 sysreg access with SIGILL guard). */
void platform_trap_init(platform_meta_t *meta);

/* Execute one trap-heavy instruction (cpuid leaf 0 on x86_64, guarded sysreg on aarch64). */
uint64_t platform_exec_trap(void);

/* Execute cpuid with an arbitrary leaf on x86_64 (falls back to platform_exec_trap elsewhere). */
uint64_t platform_exec_cpuid_leaf(uint32_t leaf);

/* Execute one serializing non-trapping instruction (mfence on x86_64, dsb sy on aarch64). */
uint64_t platform_exec_notrap(void);

/* Execute one un-cached OS syscall boundary crossing (SYS_getpid / getpid / GetThreadTimes). */
uint64_t platform_exec_syscall(void);

/* Measure anonymous page allocation + touch + unmap of `pages` 4 KiB pages; returns elapsed ns. */
uint64_t platform_page_fault_burst_ns(size_t pages);

/* Read Linux /proc/stat aggregate steal ticks (0 on non-Linux or unavailable). */
uint64_t platform_read_steal_ticks(void);

/* Query architectural virtualization indicators (x86_64 CPUID HV bit/leaf, macOS sysctl). */
void platform_query_arch_info(platform_arch_info_t *out);

/* Populate host metadata, CPU model, governor, compiler info, and self SHA-256. */
void platform_collect_metadata(platform_meta_t *meta, int target_cpu, const char *argv0);

/* Format current UTC time as ISO-8601 (YYYY-MM-DDTHH:MM:SSZ). */
void platform_utc_iso8601(char *buf, size_t len);

/* Calibrate effective cycle counter ticks per nanosecond over duration_ms. */
double platform_calibrate_cycles_per_ns(uint32_t duration_ms);

#endif /* TIMING_BENCH_PLATFORM_H */
