#ifndef TIMING_BENCH_PROBES_H
#define TIMING_BENCH_PROBES_H

#include "stats.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    size_t samples;
    size_t warmup;
    uint32_t window_sec;
    int trial_id;
    double cycles_per_ns;
    FILE *csv_fp; /* NULL when CSV logging is disabled */
} probe_config_t;

typedef struct {
    stats_summary_t tsc_ns;
    stats_summary_t clock_ns;
} probe_a_result_t;

typedef struct {
    stats_summary_t trap_ns;
    stats_summary_t notrap_ns;
    stats_summary_t diff_ns; /* paired T(trap) - T(notrap) */
    stats_summary_t syscall_ns;
    double median_ratio;
    double p99_ratio;
    double trap_to_notrap_ratio;
} probe_b_result_t;

typedef struct {
    double observation_window_sec;
    uint64_t total_iterations;
    double max_gap_ns;
    uint64_t stall_count_gt_10us;
    uint64_t stall_count_gt_100us;
    uint64_t stall_count_gt_1ms;
    double worst_stall_offset_ms;
    uint64_t steal_ticks_delta;
} probe_c_result_t;

typedef struct {
    uint64_t realtime_delta_ns;
    uint64_t monotonic_raw_delta_ns;
    uint64_t cycle_delta;
    double estimated_tsc_ghz;
    double rt_vs_mono_drift_ppm;
    double max_checkpoint_drift_ppm;
    uint32_t checkpoints;
} probe_d_result_t;

typedef struct {
    size_t pages_per_burst;
    stats_summary_t per_page_ns;
} probe_e_result_t;

typedef struct {
    size_t leaf_samples;
    double leaf0_median_ns;
    double leaf1_median_ns;
    double leaf_hv_median_ns;  /* 0x40000000 */
    double leaf_ext_median_ns; /* 0x80000000 */
    double rdtsc_zero_delta_fraction;
    uint64_t rdtsc_backward_count;
    bool rdtsc_exiting_suspected;
    const char *vm_exit_tier; /* native_silicon | single_layer_vm_exit | nested_or_emulated_vm_exit | non_x86 */
} probe_f_result_t;

int run_probe_a(const probe_config_t *cfg, probe_a_result_t *out);
int run_probe_b(const probe_config_t *cfg, const probe_a_result_t *probe_a, probe_b_result_t *out);
int run_probe_c(const probe_config_t *cfg, probe_c_result_t *out);
int run_probe_d(const probe_config_t *cfg, probe_d_result_t *out);
int run_probe_e(const probe_config_t *cfg, probe_e_result_t *out);
int run_probe_f(const probe_config_t *cfg, const probe_a_result_t *pa,
                const probe_b_result_t *pb, probe_f_result_t *out);

#endif /* TIMING_BENCH_PROBES_H */
