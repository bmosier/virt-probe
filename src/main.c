#include "platform.h"
#include "probes.h"
#include "stats.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CSV_BUFFER_BYTES (8u * 1024u * 1024u)

typedef struct {
    size_t samples;
    size_t warmup;
    uint32_t window_sec;
    int cpu;
    int trial;
    const char *csv_path;
    const char *json_path;
    const char *label;
} cli_opts_t;

static void print_usage(const char *prog) {
    fprintf(stdout,
            "Usage: %s [OPTIONS]\n\n"
            "C11 low-level timing characterization utility (Bare Metal vs. VM / Container).\n\n"
            "Options:\n"
            "  --samples N    Sample count for Probe A and Probe B (default: 10000)\n"
            "  --warmup N     Warmup iterations discarded per probe (default: 2000)\n"
            "  --window S     Observation window in seconds for Probe C and D (default: 15)\n"
            "  --cpu N|auto   Target logical core ID or 'auto' for first allowed core (default: 0)\n"
            "  --csv PATH     Destination path for raw per-sample CSV log (default: disabled)\n"
            "  --json PATH    Destination path for summary JSON (default: stdout)\n"
            "  --label STR    Environment descriptor tag (default: \"unlabeled\")\n"
            "  --trial N      Trial index for multi-run lab aggregation (default: 1)\n"
            "  --help         Show this help message and exit\n",
            prog);
}

static bool parse_u64(const char *s, uint64_t *out) {
    if (!s || s[0] == '\0' || s[0] == '-') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static int parse_args(int argc, char **argv, cli_opts_t *opts) {
    opts->samples = 10000u;
    opts->warmup = 2000u;
    opts->window_sec = 15u;
    opts->cpu = 0;
    opts->trial = 1;
    opts->csv_path = NULL;
    opts->json_path = NULL;
    opts->label = "unlabeled";

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            print_usage(argv[0]);
            exit(0);
        } else if (strcmp(arg, "--samples") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64(argv[++i], &v) || v == 0 || v > 10000000u) {
                fprintf(stderr, "error: invalid --samples value\n");
                return -1;
            }
            opts->samples = (size_t)v;
        } else if (strcmp(arg, "--warmup") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64(argv[++i], &v) || v > 10000000u) {
                fprintf(stderr, "error: invalid --warmup value\n");
                return -1;
            }
            opts->warmup = (size_t)v;
        } else if (strcmp(arg, "--window") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64(argv[++i], &v) || v == 0 || v > 3600u) {
                fprintf(stderr, "error: invalid --window value\n");
                return -1;
            }
            opts->window_sec = (uint32_t)v;
        } else if (strcmp(arg, "--cpu") == 0 && i + 1 < argc) {
            const char *cpu_arg = argv[++i];
            if (strcmp(cpu_arg, "auto") == 0) {
                opts->cpu = -1;
            } else {
                uint64_t v = 0;
                if (!parse_u64(cpu_arg, &v) || v > 4096u) {
                    fprintf(stderr, "error: invalid --cpu value\n");
                    return -1;
                }
                opts->cpu = (int)v;
            }
        } else if (strcmp(arg, "--trial") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64(argv[++i], &v) || v == 0 || v > INT_MAX) {
                fprintf(stderr, "error: invalid --trial value\n");
                return -1;
            }
            opts->trial = (int)v;
        } else if (strcmp(arg, "--csv") == 0 && i + 1 < argc) {
            opts->csv_path = argv[++i];
        } else if (strcmp(arg, "--json") == 0 && i + 1 < argc) {
            opts->json_path = argv[++i];
        } else if (strcmp(arg, "--label") == 0 && i + 1 < argc) {
            opts->label = argv[++i];
        } else {
            fprintf(stderr, "error: unknown or incomplete option: %s\n", arg);
            return -1;
        }
    }
    return 0;
}

static void json_write_escaped(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            switch (*p) {
                case '"':  fputs("\\\"", fp); break;
                case '\\': fputs("\\\\", fp); break;
                case '\b': fputs("\\b", fp);  break;
                case '\f': fputs("\\f", fp);  break;
                case '\n': fputs("\\n", fp);  break;
                case '\r': fputs("\\r", fp);  break;
                case '\t': fputs("\\t", fp);  break;
                default:
                    if (*p < 0x20u) {
                        fprintf(fp, "\\u%04x", (unsigned)*p);
                    } else {
                        fputc((int)*p, fp);
                    }
                    break;
            }
        }
    }
    fputc('"', fp);
}

static double safe_num(double x) {
    return isfinite(x) ? x : 0.0;
}

static void write_stats_fields(FILE *fp, const stats_summary_t *st, const char *indent) {
    fprintf(fp, "%s\"count\": %zu,\n", indent, st->count);
    fprintf(fp, "%s\"min_ns\": %.3f,\n", indent, safe_num(st->min_val));
    fprintf(fp, "%s\"median_ns\": %.3f,\n", indent, safe_num(st->median_val));
    fprintf(fp, "%s\"p95_ns\": %.3f,\n", indent, safe_num(st->p95_val));
    fprintf(fp, "%s\"p99_ns\": %.3f,\n", indent, safe_num(st->p99_val));
    fprintf(fp, "%s\"max_ns\": %.3f,\n", indent, safe_num(st->max_val));
    fprintf(fp, "%s\"mean_ns\": %.3f,\n", indent, safe_num(st->mean_val));
    fprintf(fp, "%s\"stddev_ns\": %.3f,\n", indent, safe_num(st->stddev_val));
    fprintf(fp, "%s\"outlier_count_3sigma\": %zu", indent, st->outlier_count_3sigma);
}

static void emit_json(
    FILE *fp,
    const cli_opts_t *opts,
    const platform_meta_t *meta,
    const char *timestamp_iso,
    const probe_a_result_t *pa,
    const probe_b_result_t *pb,
    const probe_c_result_t *pc,
    const probe_d_result_t *pd,
    const heuristic_result_t *heur
) {
    fprintf(fp, "{\n");
    fprintf(fp, "  \"metadata\": {\n");
    fprintf(fp, "    \"benchmark_version\": "); json_write_escaped(fp, TIMING_BENCH_VERSION); fprintf(fp, ",\n");
    fprintf(fp, "    \"timestamp_iso\": "); json_write_escaped(fp, timestamp_iso); fprintf(fp, ",\n");
    fprintf(fp, "    \"label\": "); json_write_escaped(fp, opts->label); fprintf(fp, ",\n");
    fprintf(fp, "    \"trial\": %d,\n", opts->trial);
    fprintf(fp, "    \"os\": "); json_write_escaped(fp, meta->os_name); fprintf(fp, ",\n");
    fprintf(fp, "    \"kernel_version\": "); json_write_escaped(fp, meta->kernel_version); fprintf(fp, ",\n");
    fprintf(fp, "    \"cpu_model\": "); json_write_escaped(fp, meta->cpu_model); fprintf(fp, ",\n");
    fprintf(fp, "    \"architecture\": "); json_write_escaped(fp, meta->architecture); fprintf(fp, ",\n");
    fprintf(fp, "    \"compiler\": "); json_write_escaped(fp, meta->compiler); fprintf(fp, ",\n");
    fprintf(fp, "    \"pinned_cpu\": %d,\n", meta->pinned_cpu);
    fprintf(fp, "    \"cpu_pinned_success\": %s,\n", meta->cpu_pinned_success ? "true" : "false");
    fprintf(fp, "    \"scaling_governor\": "); json_write_escaped(fp, meta->scaling_governor); fprintf(fp, ",\n");
    fprintf(fp, "    \"cycle_counter_source\": "); json_write_escaped(fp, meta->cycle_counter_source); fprintf(fp, ",\n");
    fprintf(fp, "    \"cycle_counter_fallback\": %s,\n", meta->cycle_counter_fallback ? "true" : "false");
    fprintf(fp, "    \"trap_mechanism\": "); json_write_escaped(fp, meta->trap_mechanism); fprintf(fp, ",\n");
    fprintf(fp, "    \"trap_sigill_encountered\": %s,\n", meta->trap_sigill_encountered ? "true" : "false");
    fprintf(fp, "    \"binary_sha256\": "); json_write_escaped(fp, meta->binary_sha256); fprintf(fp, ",\n");
    fprintf(fp, "    \"parameters\": {\n");
    fprintf(fp, "      \"samples\": %zu,\n", opts->samples);
    fprintf(fp, "      \"warmup\": %zu,\n", opts->warmup);
    fprintf(fp, "      \"window_sec\": %" PRIu32 "\n", opts->window_sec);
    fprintf(fp, "    }\n");
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"probes\": {\n");
    fprintf(fp, "    \"probe_a_fast_baseline\": {\n");
    write_stats_fields(fp, &pa->tsc_ns, "      ");
    fprintf(fp, ",\n      \"clock_monotonic_raw\": {\n");
    write_stats_fields(fp, &pa->clock_ns, "        ");
    fprintf(fp, "\n      }\n");
    fprintf(fp, "    },\n");

    fprintf(fp, "    \"probe_b_trap_overhead\": {\n");
    write_stats_fields(fp, &pb->trap_ns, "      ");
    fprintf(fp, ",\n      \"ratio_to_baseline\": {\n");
    fprintf(fp, "        \"median_ratio\": %.4f,\n", safe_num(pb->median_ratio));
    fprintf(fp, "        \"p99_ratio\": %.4f\n", safe_num(pb->p99_ratio));
    fprintf(fp, "      },\n");
    fprintf(fp, "      \"syscall_getpid\": {\n");
    write_stats_fields(fp, &pb->syscall_ns, "        ");
    fprintf(fp, "\n      }\n");
    fprintf(fp, "    },\n");

    fprintf(fp, "    \"probe_c_scheduler_jitter\": {\n");
    fprintf(fp, "      \"observation_window_sec\": %.4f,\n", safe_num(pc->observation_window_sec));
    fprintf(fp, "      \"total_iterations\": %" PRIu64 ",\n", pc->total_iterations);
    fprintf(fp, "      \"max_gap_ns\": %.3f,\n", safe_num(pc->max_gap_ns));
    fprintf(fp, "      \"stall_count_gt_10us\": %" PRIu64 ",\n", pc->stall_count_gt_10us);
    fprintf(fp, "      \"stall_count_gt_100us\": %" PRIu64 ",\n", pc->stall_count_gt_100us);
    fprintf(fp, "      \"stall_count_gt_1ms\": %" PRIu64 ",\n", pc->stall_count_gt_1ms);
    fprintf(fp, "      \"worst_stall_offset_ms\": %.3f\n", safe_num(pc->worst_stall_offset_ms));
    fprintf(fp, "    },\n");

    fprintf(fp, "    \"probe_d_clock_divergence\": {\n");
    fprintf(fp, "      \"realtime_delta_ns\": %" PRIu64 ",\n", pd->realtime_delta_ns);
    fprintf(fp, "      \"monotonic_raw_delta_ns\": %" PRIu64 ",\n", pd->monotonic_raw_delta_ns);
    fprintf(fp, "      \"cycle_delta\": %" PRIu64 ",\n", pd->cycle_delta);
    fprintf(fp, "      \"estimated_tsc_ghz\": %.6f,\n", safe_num(pd->estimated_tsc_ghz));
    fprintf(fp, "      \"rt_vs_mono_drift_ppm\": %.4f,\n", safe_num(pd->rt_vs_mono_drift_ppm));
    fprintf(fp, "      \"max_checkpoint_drift_ppm\": %.4f,\n", safe_num(pd->max_checkpoint_drift_ppm));
    fprintf(fp, "      \"checkpoints\": %" PRIu32 "\n", pd->checkpoints);
    fprintf(fp, "    }\n");
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"experimental_heuristic\": {\n");
    fprintf(fp, "    \"confidence_score\": %.4f,\n", safe_num(heur->confidence_score));
    fprintf(fp, "    \"classification_hypothesis\": "); json_write_escaped(fp, heur->classification_hypothesis); fprintf(fp, ",\n");
    fprintf(fp, "    \"calibration_note\": \"Experimental metric. Evaluates trap ratio, scheduler jitter, and clock drift. Bare metal under heavy load or throttling may mimic virtualized platforms.\",\n");
    fprintf(fp, "    \"signal_breakdown\": {\n");
    fprintf(fp, "      \"trap_latency_ratio_score\": %.4f,\n", safe_num(heur->trap_latency_ratio_score));
    fprintf(fp, "      \"preemption_jitter_score\": %.4f,\n", safe_num(heur->preemption_jitter_score));
    fprintf(fp, "      \"clock_drift_score\": %.4f\n", safe_num(heur->clock_drift_score));
    fprintf(fp, "    }\n");
    fprintf(fp, "  }\n");
    fprintf(fp, "}\n");
}

int main(int argc, char **argv) {
    cli_opts_t opts;
    if (parse_args(argc, argv, &opts) != 0) {
        return 1;
    }

    platform_meta_t meta;
    int pinned_cpu = opts.cpu;
    bool pinned_ok = platform_pin_cpu(&pinned_cpu);
    platform_collect_metadata(&meta, pinned_cpu, argc > 0 ? argv[0] : NULL);
    meta.cpu_pinned_success = pinned_ok;

    char timestamp_iso[32];
    platform_utc_iso8601(timestamp_iso, sizeof(timestamp_iso));

    FILE *csv_fp = NULL;
    char *csv_buf = NULL;
    if (opts.csv_path) {
        csv_fp = fopen(opts.csv_path, "w");
        if (!csv_fp) {
            fprintf(stderr, "error: failed to open CSV output '%s': %s\n",
                    opts.csv_path, strerror(errno));
            return 1;
        }
        csv_buf = (char *)malloc(CSV_BUFFER_BYTES);
        if (csv_buf) {
            setvbuf(csv_fp, csv_buf, _IOFBF, CSV_BUFFER_BYTES);
        }
        fprintf(csv_fp, "probe,trial_id,sample_idx,delta_ns,delta_cycles,timestamp_mono_ns,aux\n");
    }

    double cpns = platform_calibrate_cycles_per_ns(100u);

    probe_config_t pcfg;
    pcfg.samples = opts.samples;
    pcfg.warmup = opts.warmup;
    pcfg.window_sec = opts.window_sec;
    pcfg.trial_id = opts.trial;
    pcfg.cycles_per_ns = cpns;
    pcfg.csv_fp = csv_fp;

    probe_a_result_t pa;
    probe_b_result_t pb;
    probe_c_result_t pc;
    probe_d_result_t pd;

    if (run_probe_a(&pcfg, &pa) != 0 ||
        run_probe_b(&pcfg, &pa, &pb) != 0 ||
        run_probe_c(&pcfg, &pc) != 0 ||
        run_probe_d(&pcfg, &pd) != 0) {
        fprintf(stderr, "error: probe execution failed\n");
        if (csv_fp) {
            fclose(csv_fp);
        }
        free(csv_buf);
        return 1;
    }

    if (csv_fp) {
        fflush(csv_fp);
        fclose(csv_fp);
        free(csv_buf);
    }

    heuristic_result_t heur = heuristic_evaluate(
        pb.median_ratio,
        pc.observation_window_sec,
        pc.stall_count_gt_100us,
        pc.stall_count_gt_1ms,
        pc.max_gap_ns,
        pd.rt_vs_mono_drift_ppm,
        pd.max_checkpoint_drift_ppm
    );

    FILE *json_fp = stdout;
    if (opts.json_path) {
        json_fp = fopen(opts.json_path, "w");
        if (!json_fp) {
            fprintf(stderr, "error: failed to open JSON output '%s': %s\n",
                    opts.json_path, strerror(errno));
            return 1;
        }
    }

    emit_json(json_fp, &opts, &meta, timestamp_iso, &pa, &pb, &pc, &pd, &heur);

    if (opts.json_path) {
        fclose(json_fp);
    }
    return 0;
}
