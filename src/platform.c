#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "platform.h"
#include "sha256.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#if defined(_MSC_VER)
#include <intrin.h>
#include <emmintrin.h>
#pragma comment(lib, "advapi32.lib")
#endif
#elif defined(__linux__)
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>
#else
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <unistd.h>
#endif

/* ---------------- Clocks, Sleep & CPU Ramp ---------------- */

uint64_t platform_now_mono_raw_ns(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t q = (uint64_t)now.QuadPart;
    uint64_t f = (uint64_t)(freq.QuadPart > 0 ? freq.QuadPart : 1);
    uint64_t secs = q / f;
    uint64_t rem = q % f;
    return secs * 1000000000ULL + (rem * 1000000000ULL) / f;
#else
    struct timespec ts;
#if defined(CLOCK_MONOTONIC_RAW)
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
    }
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

uint64_t platform_now_realtime_ns(void) {
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    /* 100-ns intervals since 1601-01-01 -> Unix epoch 1970-01-01 */
    const uint64_t epoch_diff_100ns = 116444736000000000ULL;
    uint64_t ticks = (uli.QuadPart >= epoch_diff_100ns) ? (uli.QuadPart - epoch_diff_100ns) : 0ULL;
    return ticks * 100ULL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

void platform_sleep_ms(uint32_t ms) {
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec req;
    struct timespec rem;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
#endif
}

void platform_cpu_ramp(uint32_t ms) {
    if (ms == 0) {
        return;
    }
    uint64_t start = platform_now_mono_raw_ns();
    uint64_t target = (uint64_t)ms * 1000000ULL;
    volatile uint64_t acc = 0x9e3779b97f4a7c15ULL;
    uint64_t iters = 0;
    while (1) {
        for (int i = 0; i < 4096; ++i) {
            acc = (acc * 6364136223846793005ULL) + 1442695040888963407ULL;
        }
        ++iters;
        if ((iters & 0x0fu) == 0u) {
            if (platform_now_mono_raw_ns() - start >= target) {
                break;
            }
        }
    }
    (void)acc;
}

/* ---------------- Architecture Cycle Counter ---------------- */

bool platform_uses_cycle_fallback(void) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__)
    return false;
#else
    return true;
#endif
}

uint64_t platform_read_cycles(void) {
#if defined(_MSC_VER) && defined(_M_X64)
    _mm_lfence();
    return (uint64_t)__rdtsc();
#elif defined(__x86_64__)
    uint32_t lo = 0;
    uint32_t hi = 0;
    __asm__ __volatile__(
        "lfence\n\t"
        "rdtsc"
        : "=a"(lo), "=d"(hi)
        :
        : "memory"
    );
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#elif defined(__aarch64__) && !defined(_MSC_VER)
    uint64_t val = 0;
    __asm__ __volatile__(
        "isb\n\t"
        "mrs %0, cntvct_el0"
        : "=r"(val)
        :
        : "memory"
    );
    return val;
#else
    return platform_now_mono_raw_ns();
#endif
}

/* ---------------- Trap & Non-Trap Instructions ---------------- */

#if defined(__aarch64__) && !defined(_WIN32)
typedef enum {
    ARM64_TRAP_MIDR_EL1 = 0,
    ARM64_TRAP_CTR_EL0  = 1,
    ARM64_TRAP_CNTFRQ   = 2,
    ARM64_TRAP_FALLBACK = 3
} arm64_trap_mode_t;

static arm64_trap_mode_t g_arm64_trap_mode = ARM64_TRAP_CNTFRQ;
static sigjmp_buf g_sigill_jmp;
static volatile sig_atomic_t g_sigill_active = 0;

static void sigill_handler(int sig) {
    (void)sig;
    if (g_sigill_active) {
        siglongjmp(g_sigill_jmp, 1);
    }
}

static bool arm64_try_reg(arm64_trap_mode_t mode, uint64_t *out_val) {
    struct sigaction sa;
    struct sigaction old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigill_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGILL, &sa, &old_sa) != 0) {
        return false;
    }

    bool ok = false;
    g_sigill_active = 1;
    if (sigsetjmp(g_sigill_jmp, 1) == 0) {
        uint64_t val = 0;
        if (mode == ARM64_TRAP_MIDR_EL1) {
            __asm__ __volatile__("isb\n\tmrs %0, midr_el1\n\tisb" : "=r"(val) :: "memory");
        } else if (mode == ARM64_TRAP_CTR_EL0) {
            __asm__ __volatile__("isb\n\tmrs %0, ctr_el0\n\tisb" : "=r"(val) :: "memory");
        } else {
            __asm__ __volatile__("isb\n\tmrs %0, cntfrq_el0\n\tisb" : "=r"(val) :: "memory");
        }
        if (out_val) {
            *out_val = val;
        }
        ok = true;
    }
    g_sigill_active = 0;
    sigaction(SIGILL, &old_sa, NULL);
    return ok;
}
#endif

#if defined(__x86_64__) || defined(_M_X64)
static void x86_cpuid(uint32_t leaf, uint32_t subleaf,
                      uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
#if defined(_MSC_VER)
    int regs[4] = {0, 0, 0, 0};
    __cpuidex(regs, (int)leaf, (int)subleaf);
    *eax = (uint32_t)regs[0];
    *ebx = (uint32_t)regs[1];
    *ecx = (uint32_t)regs[2];
    *edx = (uint32_t)regs[3];
#else
    __asm__ __volatile__(
        "cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(leaf), "c"(subleaf)
        : "memory"
    );
#endif
}
#endif

void platform_trap_init(platform_meta_t *meta) {
    meta->trap_sigill_encountered = false;
#if defined(__x86_64__) || defined(_M_X64)
    snprintf(meta->trap_mechanism, sizeof(meta->trap_mechanism), "x86_64_cpuid_leaf0");
    snprintf(meta->notrap_mechanism, sizeof(meta->notrap_mechanism), "x86_64_mfence");
#elif defined(__aarch64__) && !defined(_WIN32)
    snprintf(meta->notrap_mechanism, sizeof(meta->notrap_mechanism), "aarch64_dsb_sy");
    uint64_t probe_val = 0;
    if (arm64_try_reg(ARM64_TRAP_MIDR_EL1, &probe_val)) {
        g_arm64_trap_mode = ARM64_TRAP_MIDR_EL1;
        snprintf(meta->trap_mechanism, sizeof(meta->trap_mechanism), "aarch64_mrs_midr_el1");
    } else {
        meta->trap_sigill_encountered = true;
        if (arm64_try_reg(ARM64_TRAP_CTR_EL0, &probe_val)) {
            g_arm64_trap_mode = ARM64_TRAP_CTR_EL0;
            snprintf(meta->trap_mechanism, sizeof(meta->trap_mechanism), "aarch64_mrs_ctr_el0_guarded");
        } else if (arm64_try_reg(ARM64_TRAP_CNTFRQ, &probe_val)) {
            g_arm64_trap_mode = ARM64_TRAP_CNTFRQ;
            snprintf(meta->trap_mechanism, sizeof(meta->trap_mechanism), "aarch64_mrs_cntfrq_el0_guarded");
        } else {
            g_arm64_trap_mode = ARM64_TRAP_FALLBACK;
            snprintf(meta->trap_mechanism, sizeof(meta->trap_mechanism), "aarch64_syscall_fallback");
        }
    }
#else
    snprintf(meta->trap_mechanism, sizeof(meta->trap_mechanism), "generic_syscall_fallback");
    snprintf(meta->notrap_mechanism, sizeof(meta->notrap_mechanism), "generic_noop");
#endif
}

uint64_t platform_exec_cpuid_leaf(uint32_t leaf) {
#if defined(__x86_64__) || defined(_M_X64)
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    x86_cpuid(leaf, 0u, &eax, &ebx, &ecx, &edx);
    return (uint64_t)eax ^ ((uint64_t)ebx << 32);
#else
    (void)leaf;
    return platform_exec_trap();
#endif
}

uint64_t platform_exec_trap(void) {
#if defined(__x86_64__) || defined(_M_X64)
    return platform_exec_cpuid_leaf(0u);
#elif defined(__aarch64__) && !defined(_WIN32)
    uint64_t val = 0;
    if (g_arm64_trap_mode == ARM64_TRAP_MIDR_EL1) {
        __asm__ __volatile__("isb\n\tmrs %0, midr_el1\n\tisb" : "=r"(val) :: "memory");
        return val;
    } else if (g_arm64_trap_mode == ARM64_TRAP_CTR_EL0) {
        __asm__ __volatile__("isb\n\tmrs %0, ctr_el0\n\tisb" : "=r"(val) :: "memory");
        return val;
    } else if (g_arm64_trap_mode == ARM64_TRAP_CNTFRQ) {
        __asm__ __volatile__("isb\n\tmrs %0, cntfrq_el0\n\tisb" : "=r"(val) :: "memory");
        return val;
    }
    return platform_exec_syscall();
#else
    return platform_exec_syscall();
#endif
}

uint64_t platform_exec_notrap(void) {
#if defined(_MSC_VER) && defined(_M_X64)
    _mm_mfence();
    return 1u;
#elif defined(__x86_64__)
    __asm__ __volatile__("mfence" ::: "memory");
    return 1u;
#elif defined(__aarch64__) && !defined(_WIN32)
    __asm__ __volatile__("dsb sy\n\tisb" ::: "memory");
    return 1u;
#else
    return 1u;
#endif
}

uint64_t platform_exec_syscall(void) {
#if defined(_WIN32)
    /* GetThreadTimes crosses into the NT kernel (NtQueryInformationThread). */
    FILETIME c_ft, e_ft, k_ft, u_ft;
    if (GetThreadTimes(GetCurrentThread(), &c_ft, &e_ft, &k_ft, &u_ft)) {
        return ((uint64_t)k_ft.dwLowDateTime) ^ ((uint64_t)u_ft.dwLowDateTime);
    }
    return 0u;
#elif defined(__linux__)
    return (uint64_t)syscall(SYS_getpid);
#elif defined(__APPLE__)
    return (uint64_t)getpid();
#else
    return (uint64_t)getpid();
#endif
}

/* ---------------- Memory / EPT Page-Fault Burst ---------------- */

uint64_t platform_page_fault_burst_ns(size_t pages) {
    if (pages == 0) {
        return 0;
    }
#if defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t page_sz = (si.dwPageSize > 0) ? (size_t)si.dwPageSize : 4096u;
    size_t total = pages * page_sz;

    uint64_t t0 = platform_now_mono_raw_ns();
    void *mem = VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        return 0;
    }
    volatile uint8_t *p = (volatile uint8_t *)mem;
    for (size_t i = 0; i < pages; ++i) {
        p[i * page_sz] = (uint8_t)(i & 0xffu);
    }
    VirtualFree(mem, 0, MEM_RELEASE);
    uint64_t t1 = platform_now_mono_raw_ns();
    return (t1 >= t0) ? (t1 - t0) : 0u;
#else
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0) ? (size_t)ps : 4096u;
    size_t total = pages * page_sz;

    uint64_t t0 = platform_now_mono_raw_ns();
    void *mem = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        return 0;
    }
    volatile uint8_t *p = (volatile uint8_t *)mem;
    for (size_t i = 0; i < pages; ++i) {
        p[i * page_sz] = (uint8_t)(i & 0xffu);
    }
    munmap(mem, total);
    uint64_t t1 = platform_now_mono_raw_ns();
    return (t1 >= t0) ? (t1 - t0) : 0u;
#endif
}

uint64_t platform_read_steal_ticks(void) {
#if defined(__linux__)
    FILE *fp = fopen("/proc/stat", "r");
    if (!fp) {
        return 0;
    }
    char line[512];
    uint64_t steal = 0;
    if (fgets(line, sizeof(line), fp) && strncmp(line, "cpu ", 4) == 0) {
        unsigned long long u = 0, n = 0, s = 0, id = 0, io = 0, irq = 0, sirq = 0, st = 0;
        if (sscanf(line + 4, "%llu %llu %llu %llu %llu %llu %llu %llu",
                   &u, &n, &s, &id, &io, &irq, &sirq, &st) == 8) {
            steal = (uint64_t)st;
        }
    }
    fclose(fp);
    return steal;
#else
    return 0;
#endif
}

/* ---------------- Architectural Virtualization Info ---------------- */

void platform_query_arch_info(platform_arch_info_t *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->hypervisor_vendor, sizeof(out->hypervisor_vendor), "none");

#if defined(__x86_64__) || defined(_M_X64)
    out->cpuid_supported = true;
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;

    x86_cpuid(1u, 0u, &eax, &ebx, &ecx, &edx);
    out->hypervisor_present_bit = ((ecx >> 31u) & 1u) != 0u;

    x86_cpuid(0x80000000u, 0u, &eax, &ebx, &ecx, &edx);
    if (eax >= 0x80000007u) {
        x86_cpuid(0x80000007u, 0u, &eax, &ebx, &ecx, &edx);
        out->invariant_tsc = ((edx >> 8u) & 1u) != 0u;
    }

    if (out->hypervisor_present_bit) {
        x86_cpuid(0x40000000u, 0u, &eax, &ebx, &ecx, &edx);
        char sig[13];
        memcpy(sig + 0, &ebx, 4);
        memcpy(sig + 4, &ecx, 4);
        memcpy(sig + 8, &edx, 4);
        sig[12] = '\0';
        int printable = 0;
        for (int i = 0; i < 12; ++i) {
            if (sig[i] >= 32 && sig[i] <= 126) {
                ++printable;
            } else if (sig[i] != '\0') {
                sig[i] = '?';
            }
        }
        if (printable > 0) {
            snprintf(out->hypervisor_vendor, sizeof(out->hypervisor_vendor), "%s", sig);
        }
    }
#endif

#if defined(__APPLE__)
    int hv = 0;
    size_t sz = sizeof(hv);
    if (sysctlbyname("kern.hv_vmm_present", &hv, &sz, NULL, 0) == 0) {
        out->macos_hv_vmm_present = (hv != 0);
        if (out->macos_hv_vmm_present && strcmp(out->hypervisor_vendor, "none") == 0) {
            snprintf(out->hypervisor_vendor, sizeof(out->hypervisor_vendor), "AppleHV");
        }
    }
#endif
}

/* ---------------- CPU Pinning ---------------- */

bool platform_pin_cpu(int *core_id) {
    if (!core_id) {
        return false;
    }
#if defined(_WIN32)
    int target = *core_id;
    DWORD_PTR proc_mask = 0, sys_mask = 0;
    if (target < 0) {
        if (!GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) || proc_mask == 0) {
            return false;
        }
        for (int c = 0; c < (int)(sizeof(DWORD_PTR) * 8); ++c) {
            if ((proc_mask & ((DWORD_PTR)1u << c)) != 0) {
                target = c;
                break;
            }
        }
        if (target < 0) {
            return false;
        }
    }
    if (target >= (int)(sizeof(DWORD_PTR) * 8)) {
        fprintf(stderr, "warning: target CPU %d exceeds affinity mask width\n", target);
        return false;
    }
    DWORD_PTR mask = ((DWORD_PTR)1u << target);
    if (SetThreadAffinityMask(GetCurrentThread(), mask) == 0) {
        fprintf(stderr, "warning: SetThreadAffinityMask(cpu=%d) failed (continuing unpinned)\n", target);
        return false;
    }
    *core_id = target;
    return true;
#elif defined(__linux__)
    int target = *core_id;
    if (target < 0) {
        cpu_set_t allowed;
        CPU_ZERO(&allowed);
        if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
            fprintf(stderr, "warning: sched_getaffinity() failed: %s (continuing unpinned)\n",
                    strerror(errno));
            return false;
        }
        for (int c = 0; c < CPU_SETSIZE; ++c) {
            if (CPU_ISSET(c, &allowed)) {
                target = c;
                break;
            }
        }
        if (target < 0) {
            return false;
        }
    }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(target, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        fprintf(stderr, "warning: sched_setaffinity(cpu=%d) failed: %s (continuing unpinned)\n",
                target, strerror(errno));
        return false;
    }
    *core_id = target;
    return true;
#elif defined(__APPLE__)
    fprintf(stderr, "info: hard CPU pinning is not supported on macOS (continuing unpinned, target cpu=%d)\n",
            *core_id);
    return false;
#else
    fprintf(stderr, "info: CPU pinning not implemented on this OS (continuing unpinned)\n");
    return false;
#endif
}

/* ---------------- Metadata Collection ---------------- */

static void trim_trailing_ws(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static void read_cpu_model(char *out, size_t out_len) {
    snprintf(out, out_len, "unknown");
#if defined(_WIN32)
#if defined(__x86_64__) || defined(_M_X64)
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    x86_cpuid(0x80000000u, 0u, &eax, &ebx, &ecx, &edx);
    if (eax >= 0x80000004u) {
        char brand[49];
        memset(brand, 0, sizeof(brand));
        for (uint32_t i = 0; i < 3u; ++i) {
            x86_cpuid(0x80000002u + i, 0u, &eax, &ebx, &ecx, &edx);
            memcpy(brand + i * 16u + 0u, &eax, 4);
            memcpy(brand + i * 16u + 4u, &ebx, 4);
            memcpy(brand + i * 16u + 8u, &ecx, 4);
            memcpy(brand + i * 16u + 12u, &edx, 4);
        }
        brand[48] = '\0';
        char *p = brand;
        while (*p == ' ') ++p;
        trim_trailing_ws(p);
        if (*p) {
            snprintf(out, out_len, "%s", p);
            return;
        }
    }
#endif
    HKEY hkey = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                      0, KEY_READ, &hkey) == ERROR_SUCCESS) {
        DWORD sz = (DWORD)out_len;
        if (RegQueryValueExA(hkey, "ProcessorNameString", NULL, NULL, (LPBYTE)out, &sz) == ERROR_SUCCESS) {
            out[out_len - 1] = '\0';
            trim_trailing_ws(out);
        }
        RegCloseKey(hkey);
    }
#elif defined(__linux__)
    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (!fp) {
        return;
    }
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "model name", 10) == 0 ||
            strncmp(line, "Model", 5) == 0 ||
            strncmp(line, "Hardware", 8) == 0) {
            char *colon = strchr(line, ':');
            if (colon) {
                char *val = colon + 1;
                while (*val == ' ' || *val == '\t') {
                    ++val;
                }
                trim_trailing_ws(val);
                if (val[0] != '\0') {
                    snprintf(out, out_len, "%s", val);
                    break;
                }
            }
        }
    }
    fclose(fp);
#elif defined(__APPLE__)
    size_t sz = out_len;
    if (sysctlbyname("machdep.cpu.brand_string", out, &sz, NULL, 0) == 0 && out[0] != '\0') {
        out[out_len - 1] = '\0';
        trim_trailing_ws(out);
    } else {
        sz = out_len;
        if (sysctlbyname("hw.model", out, &sz, NULL, 0) == 0 && out[0] != '\0') {
            out[out_len - 1] = '\0';
            trim_trailing_ws(out);
        }
    }
#endif
}

static void read_scaling_governor(int cpu_id, char *out, size_t out_len) {
    snprintf(out, out_len, "unavailable");
#if defined(__linux__)
    char path[128];
    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_governor",
             cpu_id >= 0 ? cpu_id : 0);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return;
    }
    char buf[64];
    if (fgets(buf, sizeof(buf), fp)) {
        trim_trailing_ws(buf);
        if (buf[0] != '\0') {
            snprintf(out, out_len, "%s", buf);
        }
    }
    fclose(fp);
#else
    (void)cpu_id;
#endif
}

static void read_binary_sha256(const char *argv0, char hex_out[65]) {
    snprintf(hex_out, 65, "unavailable");
    char exe_path[4096];
    exe_path[0] = '\0';

#if defined(_WIN32)
    DWORD n = GetModuleFileNameA(NULL, exe_path, (DWORD)(sizeof(exe_path) - 1));
    if (n > 0 && n < sizeof(exe_path)) {
        exe_path[n] = '\0';
    } else {
        exe_path[0] = '\0';
    }
#elif defined(__linux__)
    ssize_t n = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (n > 0) {
        exe_path[n] = '\0';
    }
#elif defined(__APPLE__)
    uint32_t sz = (uint32_t)sizeof(exe_path);
    if (_NSGetExecutablePath(exe_path, &sz) != 0) {
        exe_path[0] = '\0';
    }
#endif

    const char *target = exe_path[0] != '\0' ? exe_path : argv0;
    if (target && target[0] != '\0') {
        if (sha256_file_hex(target, hex_out) != 0) {
            snprintf(hex_out, 65, "unavailable");
        }
    }
}

void platform_collect_metadata(platform_meta_t *meta, int target_cpu, const char *argv0) {
    memset(meta, 0, sizeof(*meta));
    meta->pinned_cpu = target_cpu;
    meta->cycle_counter_fallback = platform_uses_cycle_fallback();

#if defined(_WIN32)
    snprintf(meta->os_name, sizeof(meta->os_name), "windows");
    snprintf(meta->kernel_version, sizeof(meta->kernel_version), "Windows NT");
    HKEY hkey = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ, &hkey) == ERROR_SUCCESS) {
        char prod[64] = "";
        char build[32] = "";
        DWORD sz1 = sizeof(prod), sz2 = sizeof(build);
        RegQueryValueExA(hkey, "ProductName", NULL, NULL, (LPBYTE)prod, &sz1);
        RegQueryValueExA(hkey, "CurrentBuildNumber", NULL, NULL, (LPBYTE)build, &sz2);
        RegCloseKey(hkey);
        prod[sizeof(prod) - 1] = '\0';
        build[sizeof(build) - 1] = '\0';
        if (prod[0] || build[0]) {
            snprintf(meta->kernel_version, sizeof(meta->kernel_version), "%.63s (build %.31s)",
                     prod[0] ? prod : "Windows", build[0] ? build : "?");
        }
    }
#if defined(_M_X64) || defined(__x86_64__)
    snprintf(meta->architecture, sizeof(meta->architecture), "x86_64");
#elif defined(_M_ARM64) || defined(__aarch64__)
    snprintf(meta->architecture, sizeof(meta->architecture), "aarch64");
#else
    snprintf(meta->architecture, sizeof(meta->architecture), "unknown");
#endif
#else
#if defined(__linux__)
    snprintf(meta->os_name, sizeof(meta->os_name), "linux");
#elif defined(__APPLE__)
    snprintf(meta->os_name, sizeof(meta->os_name), "macos");
#else
    snprintf(meta->os_name, sizeof(meta->os_name), "unix");
#endif
    struct utsname u;
    if (uname(&u) == 0) {
        snprintf(meta->kernel_version, sizeof(meta->kernel_version), "%s", u.release);
        snprintf(meta->architecture, sizeof(meta->architecture), "%s", u.machine);
    } else {
        snprintf(meta->kernel_version, sizeof(meta->kernel_version), "unknown");
        snprintf(meta->architecture, sizeof(meta->architecture), "unknown");
    }
#endif

#if defined(_MSC_VER)
    snprintf(meta->compiler, sizeof(meta->compiler), "msvc %d (-std:c11)", _MSC_VER);
#elif defined(__clang__)
    snprintf(meta->compiler, sizeof(meta->compiler), "clang %d.%d.%d (-std=c11)",
             __clang_major__, __clang_minor__, __clang_patchlevel__);
#elif defined(__GNUC__)
    snprintf(meta->compiler, sizeof(meta->compiler), "gcc %d.%d.%d (-std=c11)",
             __GNUC__, __GNUC_MINOR__, __GNUC_PATCHLEVEL__);
#else
    snprintf(meta->compiler, sizeof(meta->compiler), "unknown (-std=c11)");
#endif

#if defined(__x86_64__) || defined(_M_X64)
    snprintf(meta->cycle_counter_source, sizeof(meta->cycle_counter_source), "rdtsc_lfence");
#elif defined(__aarch64__) && !defined(_MSC_VER)
    snprintf(meta->cycle_counter_source, sizeof(meta->cycle_counter_source), "cntvct_el0_isb");
#else
    snprintf(meta->cycle_counter_source, sizeof(meta->cycle_counter_source), "monotonic_fallback");
#endif

    read_cpu_model(meta->cpu_model, sizeof(meta->cpu_model));
    read_scaling_governor(target_cpu, meta->scaling_governor, sizeof(meta->scaling_governor));
    read_binary_sha256(argv0, meta->binary_sha256);
    platform_trap_init(meta);
}

void platform_utc_iso8601(char *buf, size_t len) {
    time_t now = time(NULL);
    struct tm utc_tm;
    memset(&utc_tm, 0, sizeof(utc_tm));
#if defined(_WIN32)
    gmtime_s(&utc_tm, &now);
#else
    gmtime_r(&now, &utc_tm);
#endif
    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
}

double platform_calibrate_cycles_per_ns(uint32_t duration_ms) {
    if (platform_uses_cycle_fallback()) {
        return 1.0;
    }
    if (duration_ms < 10u) {
        duration_ms = 10u;
    }

    uint64_t t0 = platform_now_mono_raw_ns();
    uint64_t c0 = platform_read_cycles();
    platform_sleep_ms(duration_ms);
    uint64_t c1 = platform_read_cycles();
    uint64_t t1 = platform_now_mono_raw_ns();

    if (t1 <= t0 || c1 <= c0) {
        return 1.0;
    }
    return (double)(c1 - c0) / (double)(t1 - t0);
}
