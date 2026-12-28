#include "stats.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) {
        return -1;
    }
    if (da > db) {
        return 1;
    }
    return 0;
}

static double sorted_quantile(const double *sorted, size_t n, double p) {
    if (n == 0) {
        return 0.0;
    }
    if (n == 1) {
        return sorted[0];
    }
    double pos = p * (double)(n - 1);
    size_t idx = (size_t)pos;
    double frac = pos - (double)idx;
    if (idx + 1 >= n) {
        return sorted[n - 1];
    }
    return sorted[idx] * (1.0 - frac) + sorted[idx + 1] * frac;
}

static double clamp01(double x) {
    if (!isfinite(x) || x <= 0.0) {
        return 0.0;
    }
    if (x >= 1.0) {
        return 1.0;
    }
    return x;
}

int stats_compute(const double *samples, size_t count, stats_summary_t *out) {
    if (!samples || !out || count == 0) {
        return -1;
    }

    double *sorted = (double *)malloc(count * sizeof(double));
    if (!sorted) {
        return -1;
    }
    memcpy(sorted, samples, count * sizeof(double));
    qsort(sorted, count, sizeof(double), cmp_double);

    /* Pass 1: mean */
    double sum = 0.0;
    for (size_t i = 0; i < count; ++i) {
        sum += sorted[i];
    }
    double mean = sum / (double)count;

    /* Pass 2: compensated two-pass variance */
    double sum_sq = 0.0;
    double sum_diff = 0.0;
    for (size_t i = 0; i < count; ++i) {
        double d = sorted[i] - mean;
        sum_diff += d;
        sum_sq += d * d;
    }
    double variance = 0.0;
    if (count > 1) {
        double corrected = sum_sq - (sum_diff * sum_diff) / (double)count;
        if (corrected < 0.0) {
            corrected = 0.0;
        }
        variance = corrected / (double)(count - 1);
    }
    double stddev = sqrt(variance);

    /* Count 3-sigma outliers: |x_i - mu| > 3 * sigma */
    size_t outliers = 0;
    if (stddev > 0.0) {
        double thresh = 3.0 * stddev;
        for (size_t i = 0; i < count; ++i) {
            if (fabs(sorted[i] - mean) > thresh) {
                ++outliers;
            }
        }
    }

    out->count = count;
    out->min_val = sorted[0];
    out->median_val = sorted_quantile(sorted, count, 0.50);
    out->p95_val = sorted_quantile(sorted, count, 0.95);
    out->p99_val = sorted_quantile(sorted, count, 0.99);
    out->max_val = sorted[count - 1];
    out->mean_val = mean;
    out->stddev_val = stddev;
    out->outlier_count_3sigma = outliers;

    free(sorted);
    return 0;
}

heuristic_result_t heuristic_evaluate(
    double trap_median_ratio,
    double observation_window_sec,
    uint64_t stall_count_gt_100us,
    uint64_t stall_count_gt_1ms,
    double max_gap_ns,
    double rt_vs_mono_drift_ppm,
    double max_checkpoint_drift_ppm
) {
    const double w_trap = 0.50;
    const double w_jitter = 0.35;
    const double w_drift = 0.15;

    /* 1. Trap Signal Score: <= 2.0 -> 0.0, >= 15.0 -> 1.0 */
    double s_trap = clamp01((trap_median_ratio - 2.0) / 13.0);

    /* 2. Jitter Signal Score: normalized by observation window */
    double win = observation_window_sec > 0.0 ? observation_window_sec : 1.0;
    double rate_1ms = (double)stall_count_gt_1ms / win;     /* deep steals per second */
    double rate_100us = (double)stall_count_gt_100us / win; /* preemptions per second */
    double gap_term = clamp01((max_gap_ns - 100000.0) / 4900000.0); /* 100us..5ms */
    double s_jitter = clamp01(0.55 * clamp01(rate_1ms / 1.0) +
                              0.25 * clamp01(rate_100us / 10.0) +
                              0.20 * gap_term);

    /* 3. Clock Stability Score: >= 100 ppm drift or checkpoint step -> 1.0 */
    double worst_ppm = fabs(rt_vs_mono_drift_ppm);
    if (fabs(max_checkpoint_drift_ppm) > worst_ppm) {
        worst_ppm = fabs(max_checkpoint_drift_ppm);
    }
    double s_drift = clamp01(worst_ppm / 100.0);

    double s_total = clamp01(w_trap * s_trap + w_jitter * s_jitter + w_drift * s_drift);

    const char *label = "bare_metal_like";
    if (s_trap < 0.20 && s_jitter >= 0.70) {
        /* Contradictory signals: native instruction decoding alongside heavy preemption */
        label = "inconclusive";
    } else if (s_total >= 0.65) {
        label = "vm_like";
    } else if (s_total >= 0.30) {
        label = "container_like";
    } else {
        label = "bare_metal_like";
    }

    heuristic_result_t res;
    res.trap_latency_ratio_score = s_trap;
    res.preemption_jitter_score = s_jitter;
    res.clock_drift_score = s_drift;
    res.confidence_score = s_total;
    res.classification_hypothesis = label;
    return res;
}
