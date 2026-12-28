#include "../src/sha256.h"
#include "../src/stats.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int approx_eq(double a, double b, double eps) {
    return fabs(a - b) <= eps;
}

static void test_stats_basic(void) {
    /* Unsorted vector 1..100 */
    double data[100];
    for (int i = 0; i < 100; ++i) {
        data[i] = (double)(100 - i);
    }

    stats_summary_t s;
    assert(stats_compute(data, 100, &s) == 0);
    assert(s.count == 100);
    assert(approx_eq(s.min_val, 1.0, 1e-9));
    assert(approx_eq(s.max_val, 100.0, 1e-9));
    assert(approx_eq(s.median_val, 50.5, 1e-9));
    assert(approx_eq(s.p95_val, 95.05, 1e-9));
    assert(approx_eq(s.p99_val, 99.01, 1e-9));
    assert(approx_eq(s.mean_val, 50.5, 1e-9));
    /* Sample stddev of 1..100 = sqrt(100*101/12) ~= 29.011491975882 */
    assert(approx_eq(s.stddev_val, 29.011491975882, 1e-6));
    assert(s.outlier_count_3sigma == 0);

    /* Ensure caller array was not mutated */
    assert(approx_eq(data[0], 100.0, 1e-9));
    assert(approx_eq(data[99], 1.0, 1e-9));
}

static void test_stats_outliers(void) {
    double data[20];
    for (int i = 0; i < 19; ++i) {
        data[i] = 10.0;
    }
    data[19] = 1000.0; /* clear 3-sigma outlier */

    stats_summary_t s;
    assert(stats_compute(data, 20, &s) == 0);
    assert(approx_eq(s.min_val, 10.0, 1e-9));
    assert(approx_eq(s.median_val, 10.0, 1e-9));
    assert(approx_eq(s.max_val, 1000.0, 1e-9));
    assert(s.outlier_count_3sigma == 1);
}

static void test_heuristic_buckets(void) {
    /* Bare-metal-like */
    heuristic_result_t bm = heuristic_evaluate(1.15, 15.0, 0, 0, 42000.0, 0.05, 0.1);
    assert(strcmp(bm.classification_hypothesis, "bare_metal_like") == 0);
    assert(bm.confidence_score < 0.30);

    /* VM-like */
    heuristic_result_t vm = heuristic_evaluate(28.0, 15.0, 40, 20, 6000000.0, 120.0, 150.0);
    assert(strcmp(vm.classification_hypothesis, "vm_like") == 0);
    assert(vm.confidence_score >= 0.65);

    /* Contradictory: native trap latency + severe scheduler stalls -> inconclusive */
    heuristic_result_t inc = heuristic_evaluate(1.2, 15.0, 300, 30, 8000000.0, 0.5, 1.0);
    assert(strcmp(inc.classification_hypothesis, "inconclusive") == 0);
}

static void test_sha256_nist_vector(void) {
    static const char *expected =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    static const char hex_digits[] = "0123456789abcdef";

    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)"abc", 3);
    uint8_t digest[32];
    sha256_final(&ctx, digest);

    char actual[65];
    for (int i = 0; i < 32; ++i) {
        actual[i * 2] = hex_digits[(digest[i] >> 4) & 0x0fu];
        actual[i * 2 + 1] = hex_digits[digest[i] & 0x0fu];
    }
    actual[64] = '\0';
    assert(strcmp(actual, expected) == 0);
}

int main(void) {
    test_stats_basic();
    test_stats_outliers();
    test_heuristic_buckets();
    test_sha256_nist_vector();
    printf("All unit tests passed.\n");
    return 0;
}
