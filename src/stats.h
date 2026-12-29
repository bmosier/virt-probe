#ifndef TIMING_BENCH_STATS_H
#define TIMING_BENCH_STATS_H

#include "env_probes.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    size_t count;
    double min_val;
    double median_val;
    double p95_val;
    double p99_val;
    double max_val;
    double mean_val;
    double stddev_val;
    size_t outlier_count_3sigma;
} stats_summary_t;

typedef struct {
    double trap_latency_ratio_score;
    double preemption_jitter_score;
    double clock_drift_score;
    double confidence_score;
    const char *classification_hypothesis;
} heuristic_result_t;

typedef struct {
    /* Timing inputs */
    double trap_median_ns;
    double trap_minus_notrap_ns;
    double trap_median_ratio;
    double trap_to_notrap_ratio;
    double observation_window_sec;
    uint64_t stall_count_gt_100us;
    uint64_t stall_count_gt_1ms;
    double max_gap_ns;
    uint64_t steal_ticks_delta;
    double rt_vs_mono_drift_ppm;
    double max_checkpoint_drift_ppm;
    double page_fault_median_ns;
    bool rdtsc_exiting_suspected;
    bool is_x86_64;

    /* Environment introspection signals */
    const env_signals_t *env;
} detection_inputs_t;

typedef struct {
    /* Per-plane normalized scores [0.0, 1.0] */
    double timing_trap_score;
    double timing_jitter_score;
    double timing_drift_score;
    double timing_vm_score;
    double arch_vm_score;
    double hardware_vm_score;

    /* Two orthogonal axes */
    double vm_confidence;
    double container_confidence;

    /* Final 2x2 verdict */
    const char *classification; /* bare_metal | container | vm | container_in_vm | inconclusive */
    char detected_hypervisor[64];
    char detected_container_runtime[64];

    /* Cross-layer contradiction / evasion indicators */
    bool anomaly_masked_hypervisor_cpuid;
    bool anomaly_spoofed_or_stripped_dmi;
    bool anomaly_hidden_container_markers;
    bool anomaly_noisy_host_contradiction;
    bool anomaly_rdtsc_exiting_suspected;
} detection_verdict_t;

int stats_compute(const double *samples, size_t count, stats_summary_t *out);

heuristic_result_t heuristic_evaluate(
    double trap_median_ratio,
    double observation_window_sec,
    uint64_t stall_count_gt_100us,
    uint64_t stall_count_gt_1ms,
    double max_gap_ns,
    double rt_vs_mono_drift_ppm,
    double max_checkpoint_drift_ppm
);

detection_verdict_t detection_evaluate(const detection_inputs_t *in);

#endif /* TIMING_BENCH_STATS_H */
