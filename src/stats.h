#ifndef TIMING_BENCH_STATS_H
#define TIMING_BENCH_STATS_H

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

/*
 * Computes exact sorted quantiles (min, p50, p95, p99, max), two-pass mean
 * and sample standard deviation, and 3-sigma outlier count.
 * Copies input so caller's array order is preserved.
 * Returns 0 on success, -1 on invalid input or allocation failure.
 */
int stats_compute(const double *samples, size_t count, stats_summary_t *out);

/*
 * Evaluates the experimental multi-signal heuristic from spec Section 4.4.
 */
heuristic_result_t heuristic_evaluate(
    double trap_median_ratio,
    double observation_window_sec,
    uint64_t stall_count_gt_100us,
    uint64_t stall_count_gt_1ms,
    double max_gap_ns,
    double rt_vs_mono_drift_ppm,
    double max_checkpoint_drift_ppm
);

#endif /* TIMING_BENCH_STATS_H */
