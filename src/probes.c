#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "probes.h"
#include "platform.h"

#include <inttypes.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define JITTER_RING_CAPACITY 65536u
#define PROBE_E_PAGES_PER_BURST 256u

typedef struct {
    size_t sample_idx;
    double delta_ns;
    uint64_t delta_cycles;
    uint64_t timestamp_mono_ns;
    const char *aux;
} csv_record_t;

static void write_csv_records(FILE *fp, const char *probe_name, int trial_id,
                              const csv_record_t *recs, size_t count) {
    if (!fp || !recs || count == 0) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        fprintf(fp, "%s,%d,%zu,%.3f,%" PRIu64 ",%" PRIu64 ",%s\n",
                probe_name,
                trial_id,
                recs[i].sample_idx,
                recs[i].delta_ns,
                recs[i].delta_cycles,
                recs[i].timestamp_mono_ns,
                recs[i].aux ? recs[i].aux : "");
    }
}

/* ---------------- Probe A: Fast Baseline ---------------- */

int run_probe_a(const probe_config_t *cfg, probe_a_result_t *out) {
    if (!cfg || !out || cfg->samples == 0) {
        return -1;
    }

    const double inv_cpns = (cfg->cycles_per_ns > 0.0) ? (1.0 / cfg->cycles_per_ns) : 1.0;

    platform_cpu_ramp(25u);

    volatile uint64_t sink = 0;
    for (size_t i = 0; i < cfg->warmup; ++i) {
        uint64_t c0 = platform_read_cycles();
        uint64_t c1 = platform_read_cycles();
        uint64_t t0 = platform_now_mono_raw_ns();
        uint64_t t1 = platform_now_mono_raw_ns();
        sink += (c1 - c0) + (t1 - t0);
    }
    (void)sink;

    double *tsc_samples = (double *)malloc(cfg->samples * sizeof(double));
    double *clk_samples = (double *)malloc(cfg->samples * sizeof(double));
    csv_record_t *tsc_csv = NULL;
    csv_record_t *clk_csv = NULL;

    if (!tsc_samples || !clk_samples) {
        free(tsc_samples);
        free(clk_samples);
        return -1;
    }
    if (cfg->csv_fp) {
        tsc_csv = (csv_record_t *)malloc(cfg->samples * sizeof(csv_record_t));
        clk_csv = (csv_record_t *)malloc(cfg->samples * sizeof(csv_record_t));
        if (!tsc_csv || !clk_csv) {
            free(tsc_samples);
            free(clk_samples);
            free(tsc_csv);
            free(clk_csv);
            return -1;
        }
    }

    for (size_t i = 0; i < cfg->samples; ++i) {
        uint64_t c0 = platform_read_cycles();
        uint64_t c1 = platform_read_cycles();
        uint64_t dc = (c1 >= c0) ? (c1 - c0) : 0u;
        double ns_tsc = (double)dc * inv_cpns;
        tsc_samples[i] = ns_tsc;

        uint64_t t0 = platform_now_mono_raw_ns();
        uint64_t t1 = platform_now_mono_raw_ns();
        uint64_t dt = (t1 >= t0) ? (t1 - t0) : 0u;
        clk_samples[i] = (double)dt;

        if (cfg->csv_fp) {
            tsc_csv[i].sample_idx = i;
            tsc_csv[i].delta_ns = ns_tsc;
            tsc_csv[i].delta_cycles = dc;
            tsc_csv[i].timestamp_mono_ns = t0;
            tsc_csv[i].aux = "tsc";

            clk_csv[i].sample_idx = i;
            clk_csv[i].delta_ns = (double)dt;
            clk_csv[i].delta_cycles = (uint64_t)((double)dt * cfg->cycles_per_ns);
            clk_csv[i].timestamp_mono_ns = t1;
            clk_csv[i].aux = "mono_raw";
        }
    }

    int rc = 0;
    if (stats_compute(tsc_samples, cfg->samples, &out->tsc_ns) != 0 ||
        stats_compute(clk_samples, cfg->samples, &out->clock_ns) != 0) {
        rc = -1;
    }

    if (cfg->csv_fp) {
        write_csv_records(cfg->csv_fp, "probe_a_tsc", cfg->trial_id, tsc_csv, cfg->samples);
        write_csv_records(cfg->csv_fp, "probe_a_clock", cfg->trial_id, clk_csv, cfg->samples);
    }

    free(tsc_samples);
    free(clk_samples);
    free(tsc_csv);
    free(clk_csv);
    return rc;
}

/* ---------------- Probe B: Trap vs Non-Trap Differential & Syscall Penalty ---------------- */

int run_probe_b(const probe_config_t *cfg, const probe_a_result_t *probe_a, probe_b_result_t *out) {
    if (!cfg || !probe_a || !out || cfg->samples == 0) {
        return -1;
    }

    const double inv_cpns = (cfg->cycles_per_ns > 0.0) ? (1.0 / cfg->cycles_per_ns) : 1.0;

    volatile uint64_t sink = 0;
    for (size_t i = 0; i < cfg->warmup; ++i) {
        sink ^= platform_exec_trap();
        sink ^= platform_exec_notrap();
        sink ^= platform_exec_syscall();
    }
    (void)sink;

    double *trap_samples = (double *)malloc(cfg->samples * sizeof(double));
    double *notrap_samples = (double *)malloc(cfg->samples * sizeof(double));
    double *diff_samples = (double *)malloc(cfg->samples * sizeof(double));
    double *sys_samples = (double *)malloc(cfg->samples * sizeof(double));
    csv_record_t *trap_csv = NULL;
    csv_record_t *notrap_csv = NULL;
    csv_record_t *sys_csv = NULL;

    if (!trap_samples || !notrap_samples || !diff_samples || !sys_samples) {
        free(trap_samples);
        free(notrap_samples);
        free(diff_samples);
        free(sys_samples);
        return -1;
    }
    if (cfg->csv_fp) {
        trap_csv = (csv_record_t *)malloc(cfg->samples * sizeof(csv_record_t));
        notrap_csv = (csv_record_t *)malloc(cfg->samples * sizeof(csv_record_t));
        sys_csv = (csv_record_t *)malloc(cfg->samples * sizeof(csv_record_t));
        if (!trap_csv || !notrap_csv || !sys_csv) {
            free(trap_samples);
            free(notrap_samples);
            free(diff_samples);
            free(sys_samples);
            free(trap_csv);
            free(notrap_csv);
            free(sys_csv);
            return -1;
        }
    }

    for (size_t i = 0; i < cfg->samples; ++i) {
        uint64_t c0 = platform_read_cycles();
        uint64_t r_trap = platform_exec_trap();
        uint64_t c1 = platform_read_cycles();
        uint64_t dc_trap = (c1 >= c0) ? (c1 - c0) : 0u;
        double ns_trap = (double)dc_trap * inv_cpns;
        trap_samples[i] = ns_trap;
        sink ^= r_trap;

        uint64_t n0 = platform_read_cycles();
        uint64_t r_notrap = platform_exec_notrap();
        uint64_t n1 = platform_read_cycles();
        uint64_t dc_notrap = (n1 >= n0) ? (n1 - n0) : 0u;
        double ns_notrap = (double)dc_notrap * inv_cpns;
        notrap_samples[i] = ns_notrap;
        sink ^= r_notrap;

        diff_samples[i] = (ns_trap > ns_notrap) ? (ns_trap - ns_notrap) : 0.0;

        uint64_t s0 = platform_read_cycles();
        uint64_t r_sys = platform_exec_syscall();
        uint64_t s1 = platform_read_cycles();
        uint64_t dc_sys = (s1 >= s0) ? (s1 - s0) : 0u;
        double ns_sys = (double)dc_sys * inv_cpns;
        sys_samples[i] = ns_sys;
        sink ^= r_sys;

        if (cfg->csv_fp) {
            uint64_t ts = platform_now_mono_raw_ns();
            trap_csv[i].sample_idx = i;
            trap_csv[i].delta_ns = ns_trap;
            trap_csv[i].delta_cycles = dc_trap;
            trap_csv[i].timestamp_mono_ns = ts;
            trap_csv[i].aux = "trap";

            notrap_csv[i].sample_idx = i;
            notrap_csv[i].delta_ns = ns_notrap;
            notrap_csv[i].delta_cycles = dc_notrap;
            notrap_csv[i].timestamp_mono_ns = ts;
            notrap_csv[i].aux = "notrap";

            sys_csv[i].sample_idx = i;
            sys_csv[i].delta_ns = ns_sys;
            sys_csv[i].delta_cycles = dc_sys;
            sys_csv[i].timestamp_mono_ns = ts;
            sys_csv[i].aux = "syscall";
        }
    }

    int rc = 0;
    if (stats_compute(trap_samples, cfg->samples, &out->trap_ns) != 0 ||
        stats_compute(notrap_samples, cfg->samples, &out->notrap_ns) != 0 ||
        stats_compute(diff_samples, cfg->samples, &out->diff_ns) != 0 ||
        stats_compute(sys_samples, cfg->samples, &out->syscall_ns) != 0) {
        rc = -1;
    } else {
        double base_med = probe_a->tsc_ns.median_val > 1e-6 ? probe_a->tsc_ns.median_val : 1.0;
        double base_p99 = probe_a->tsc_ns.p99_val > 1e-6 ? probe_a->tsc_ns.p99_val : 1.0;
        double notrap_med = out->notrap_ns.median_val > 1e-6 ? out->notrap_ns.median_val : 1.0;
        out->median_ratio = out->trap_ns.median_val / base_med;
        out->p99_ratio = out->trap_ns.p99_val / base_p99;
        out->trap_to_notrap_ratio = out->trap_ns.median_val / notrap_med;
    }

    if (cfg->csv_fp) {
        write_csv_records(cfg->csv_fp, "probe_b_trap", cfg->trial_id, trap_csv, cfg->samples);
        write_csv_records(cfg->csv_fp, "probe_b_notrap", cfg->trial_id, notrap_csv, cfg->samples);
        write_csv_records(cfg->csv_fp, "probe_b_syscall", cfg->trial_id, sys_csv, cfg->samples);
    }

    free(trap_samples);
    free(notrap_samples);
    free(diff_samples);
    free(sys_samples);
    free(trap_csv);
    free(notrap_csv);
    free(sys_csv);
    return rc;
}

/* ---------------- Probe C: Preemption & Scheduler Jitter ---------------- */

int run_probe_c(const probe_config_t *cfg, probe_c_result_t *out) {
    if (!cfg || !out || cfg->window_sec == 0) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    const double cpns = (cfg->cycles_per_ns > 0.0) ? cfg->cycles_per_ns : 1.0;
    const double inv_cpns = 1.0 / cpns;

    const uint64_t thresh_10us_cyc  = (uint64_t)(10000.0 * cpns);
    const uint64_t thresh_100us_cyc = (uint64_t)(100000.0 * cpns);
    const uint64_t thresh_1ms_cyc   = (uint64_t)(1000000.0 * cpns);

    csv_record_t *ring = NULL;
    size_t ring_count = 0;
    if (cfg->csv_fp) {
        ring = (csv_record_t *)malloc(JITTER_RING_CAPACITY * sizeof(csv_record_t));
        if (!ring) {
            return -1;
        }
    }

    for (size_t i = 0; i < cfg->warmup; ++i) {
        (void)platform_read_cycles();
    }

    const uint64_t steal_start = platform_read_steal_ticks();
    const uint64_t window_ns = (uint64_t)cfg->window_sec * 1000000000ULL;
    const uint64_t start_mono = platform_now_mono_raw_ns();

    uint64_t prev = platform_read_cycles();
    uint64_t iterations = 0;
    uint64_t max_gap_cyc = 0;
    uint64_t worst_stall_mono = start_mono;

    for (;;) {
        uint64_t cur = platform_read_cycles();
        uint64_t dc = (cur >= prev) ? (cur - prev) : 0u;
        prev = cur;
        ++iterations;

        if (dc > max_gap_cyc) {
            max_gap_cyc = dc;
            worst_stall_mono = platform_now_mono_raw_ns();
        }

        if (dc > thresh_10us_cyc) {
            ++out->stall_count_gt_10us;
            const char *bucket = "gt_10us";
            if (dc > thresh_100us_cyc) {
                ++out->stall_count_gt_100us;
                bucket = "gt_100us";
                if (dc > thresh_1ms_cyc) {
                    ++out->stall_count_gt_1ms;
                    bucket = "gt_1ms";
                }
            }
            if (ring && ring_count < JITTER_RING_CAPACITY) {
                ring[ring_count].sample_idx = ring_count;
                ring[ring_count].delta_ns = (double)dc * inv_cpns;
                ring[ring_count].delta_cycles = dc;
                ring[ring_count].timestamp_mono_ns = platform_now_mono_raw_ns();
                ring[ring_count].aux = bucket;
                ++ring_count;
            }
        }

        if ((iterations & 0x3fffULL) == 0u) {
            uint64_t now_mono = platform_now_mono_raw_ns();
            if (now_mono - start_mono >= window_ns) {
                out->observation_window_sec = (double)(now_mono - start_mono) / 1e9;
                break;
            }
        }
    }

    uint64_t steal_end = platform_read_steal_ticks();
    out->steal_ticks_delta = (steal_end >= steal_start) ? (steal_end - steal_start) : 0u;
    out->total_iterations = iterations;
    out->max_gap_ns = (double)max_gap_cyc * inv_cpns;
    out->worst_stall_offset_ms = (worst_stall_mono >= start_mono)
        ? (double)(worst_stall_mono - start_mono) / 1e6
        : 0.0;

    if (cfg->csv_fp && ring_count > 0) {
        write_csv_records(cfg->csv_fp, "probe_c_jitter", cfg->trial_id, ring, ring_count);
    }

    free(ring);
    return 0;
}

/* ---------------- Probe D: Multi-Clock Divergence ---------------- */

int run_probe_d(const probe_config_t *cfg, probe_d_result_t *out) {
    if (!cfg || !out || cfg->window_sec == 0) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

    uint64_t rt_start = platform_now_realtime_ns();
    uint64_t mono_start = platform_now_mono_raw_ns();
    uint64_t cyc_start = platform_read_cycles();

    uint64_t prev_rt = rt_start;
    uint64_t prev_mono = mono_start;
    double max_cp_ppm = 0.0;

    for (uint32_t sec = 0; sec < cfg->window_sec; ++sec) {
        platform_sleep_ms(1000u);
        uint64_t rt_now = platform_now_realtime_ns();
        uint64_t mono_now = platform_now_mono_raw_ns();

        int64_t d_rt = (int64_t)(rt_now - prev_rt);
        int64_t d_mono = (int64_t)(mono_now - prev_mono);
        if (d_mono > 0) {
            double cp_ppm = ((double)(d_rt - d_mono) / (double)d_mono) * 1e6;
            if (fabs(cp_ppm) > fabs(max_cp_ppm)) {
                max_cp_ppm = cp_ppm;
            }
        }
        prev_rt = rt_now;
        prev_mono = mono_now;
        ++out->checkpoints;
    }

    uint64_t cyc_end = platform_read_cycles();
    uint64_t mono_end = platform_now_mono_raw_ns();
    uint64_t rt_end = platform_now_realtime_ns();

    uint64_t d_mono_total = (mono_end >= mono_start) ? (mono_end - mono_start) : 0u;
    int64_t d_rt_signed = (int64_t)(rt_end - rt_start);
    uint64_t d_cyc_total = (cyc_end >= cyc_start) ? (cyc_end - cyc_start) : 0u;

    out->realtime_delta_ns = (d_rt_signed > 0) ? (uint64_t)d_rt_signed : 0u;
    out->monotonic_raw_delta_ns = d_mono_total;
    out->cycle_delta = d_cyc_total;

    if (d_mono_total > 0) {
        out->estimated_tsc_ghz = (double)d_cyc_total / (double)d_mono_total;
        out->rt_vs_mono_drift_ppm = ((double)(d_rt_signed - (int64_t)d_mono_total) /
                                     (double)d_mono_total) * 1e6;
    }
    out->max_checkpoint_drift_ppm = max_cp_ppm;
    return 0;
}

/* ---------------- Probe E: Memory / EPT Page-Fault Overhead ---------------- */

int run_probe_e(const probe_config_t *cfg, probe_e_result_t *out) {
    if (!cfg || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->pages_per_burst = PROBE_E_PAGES_PER_BURST;

    size_t bursts = cfg->samples / 20u;
    if (bursts < 32u) {
        bursts = 32u;
    }
    if (bursts > 500u) {
        bursts = 500u;
    }

    for (size_t i = 0; i < 8u; ++i) {
        (void)platform_page_fault_burst_ns(PROBE_E_PAGES_PER_BURST);
    }

    double *per_page = (double *)malloc(bursts * sizeof(double));
    csv_record_t *csv = NULL;
    if (!per_page) {
        return -1;
    }
    if (cfg->csv_fp) {
        csv = (csv_record_t *)malloc(bursts * sizeof(csv_record_t));
        if (!csv) {
            free(per_page);
            return -1;
        }
    }

    for (size_t i = 0; i < bursts; ++i) {
        uint64_t ns = platform_page_fault_burst_ns(PROBE_E_PAGES_PER_BURST);
        double pp = (double)ns / (double)PROBE_E_PAGES_PER_BURST;
        per_page[i] = pp;
        if (cfg->csv_fp) {
            csv[i].sample_idx = i;
            csv[i].delta_ns = pp;
            csv[i].delta_cycles = (uint64_t)(pp * cfg->cycles_per_ns);
            csv[i].timestamp_mono_ns = platform_now_mono_raw_ns();
            csv[i].aux = "page_fault_ns";
        }
    }

    int rc = stats_compute(per_page, bursts, &out->per_page_ns);
    if (cfg->csv_fp) {
        write_csv_records(cfg->csv_fp, "probe_e_page_fault", cfg->trial_id, csv, bursts);
    }
    free(per_page);
    free(csv);
    return rc;
}

/* ---------------- Probe F: Multi-Leaf CPUID & RDTSC Exiting Profile ---------------- */

static double measure_cpuid_leaf_median_ns(uint32_t leaf, size_t n, double inv_cpns) {
    double *buf = (double *)malloc(n * sizeof(double));
    if (!buf) {
        return 0.0;
    }
    volatile uint64_t sink = 0;
    for (size_t i = 0; i < 64u; ++i) {
        sink ^= platform_exec_cpuid_leaf(leaf);
    }
    for (size_t i = 0; i < n; ++i) {
        uint64_t c0 = platform_read_cycles();
        sink ^= platform_exec_cpuid_leaf(leaf);
        uint64_t c1 = platform_read_cycles();
        uint64_t dc = (c1 >= c0) ? (c1 - c0) : 0u;
        buf[i] = (double)dc * inv_cpns;
    }
    (void)sink;
    stats_summary_t st;
    double med = 0.0;
    if (stats_compute(buf, n, &st) == 0) {
        med = st.median_val;
    }
    free(buf);
    return med;
}

int run_probe_f(const probe_config_t *cfg, const probe_a_result_t *pa,
                const probe_b_result_t *pb, probe_f_result_t *out) {
    if (!cfg || !pa || !pb || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    const double inv_cpns = (cfg->cycles_per_ns > 0.0) ? (1.0 / cfg->cycles_per_ns) : 1.0;
    size_t n = cfg->samples / 10u;
    if (n < 100u) n = 100u;
    if (n > 2000u) n = 2000u;
    out->leaf_samples = n;

    /* Check back-to-back cycle counter monotonicity & zero-delta fraction */
    uint64_t zeros = 0;
    uint64_t backwards = 0;
    for (size_t i = 0; i < n; ++i) {
        uint64_t c0 = platform_read_cycles();
        uint64_t c1 = platform_read_cycles();
        if (c1 == c0) {
            ++zeros;
        } else if (c1 < c0) {
            ++backwards;
        }
    }
    out->rdtsc_zero_delta_fraction = (double)zeros / (double)n;
    out->rdtsc_backward_count = backwards;

#if defined(__x86_64__) || defined(_M_X64)
    out->leaf0_median_ns = measure_cpuid_leaf_median_ns(0x0u, n, inv_cpns);
    out->leaf1_median_ns = measure_cpuid_leaf_median_ns(0x1u, n, inv_cpns);
    out->leaf_hv_median_ns = measure_cpuid_leaf_median_ns(0x40000000u, n, inv_cpns);
    out->leaf_ext_median_ns = measure_cpuid_leaf_median_ns(0x80000000u, n, inv_cpns);

    if (pa->tsc_ns.median_val >= 150.0) {
        out->rdtsc_exiting_suspected = true;
    }

    if (out->leaf0_median_ns >= 2500.0 || out->rdtsc_exiting_suspected) {
        out->vm_exit_tier = "nested_or_emulated_vm_exit";
    } else if (pb->diff_ns.median_val >= 120.0 || out->leaf0_median_ns >= 250.0) {
        out->vm_exit_tier = "single_layer_vm_exit";
    } else {
        out->vm_exit_tier = "native_silicon";
    }
#else
    out->vm_exit_tier = "non_x86";
#endif
    return 0;
}
