#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "stats.h"

#include <math.h>
#include <stdio.h>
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

    double sum = 0.0;
    for (size_t i = 0; i < count; ++i) {
        sum += sorted[i];
    }
    double mean = sum / (double)count;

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
    const double w_trap = 0.70;
    const double w_jitter = 0.20;
    const double w_drift = 0.10;

    double s_trap = clamp01((trap_median_ratio - 3.0) / 12.0);

    double win = observation_window_sec > 0.0 ? observation_window_sec : 1.0;
    double rate_1ms = (double)stall_count_gt_1ms / win;
    double rate_100us = (double)stall_count_gt_100us / win;
    double gap_term = clamp01((max_gap_ns - 100000.0) / 4900000.0);
    double s_jitter = clamp01(0.55 * clamp01(rate_1ms / 1.0) +
                              0.25 * clamp01(rate_100us / 10.0) +
                              0.20 * gap_term);

    double worst_ppm = fabs(rt_vs_mono_drift_ppm);
    if (fabs(max_checkpoint_drift_ppm) > worst_ppm) {
        worst_ppm = fabs(max_checkpoint_drift_ppm);
    }
    double s_drift = clamp01(worst_ppm / 100.0);

    double s_total = clamp01(w_trap * s_trap + w_jitter * s_jitter + w_drift * s_drift);

    const char *label = "bare_metal_like";
    if (s_trap < 0.20 && s_jitter >= 0.70) {
        label = "inconclusive";
    } else if (s_total >= 0.65) {
        label = "vm_like";
    } else if (s_total >= 0.30) {
        label = "container_like";
    }

    heuristic_result_t res;
    res.trap_latency_ratio_score = s_trap;
    res.preemption_jitter_score = s_jitter;
    res.clock_drift_score = s_drift;
    res.confidence_score = s_total;
    res.classification_hypothesis = label;
    return res;
}

detection_verdict_t detection_evaluate(const detection_inputs_t *in) {
    detection_verdict_t v;
    memset(&v, 0, sizeof(v));
    snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "none");
    snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime), "none");
    v.classification = "bare_metal";

    if (!in) {
        return v;
    }

    /* -------- Plane 1: Microarchitectural Timing VM Score -------- */
    double ratio_score = clamp01((in->trap_median_ratio - 5.0) / 13.0);
    double notrap_ratio_score = clamp01((in->trap_to_notrap_ratio - 4.0) / 12.0);
    double abs_diff_score = 0.0;
    if (in->is_x86_64) {
        abs_diff_score = clamp01((in->trap_minus_notrap_ns - 120.0) / 300.0);
    }
    double s_trap = abs_diff_score;
    if (ratio_score > s_trap && (!in->is_x86_64 || in->trap_median_ns > 150.0)) {
        s_trap = ratio_score;
    }
    if (notrap_ratio_score > s_trap && (!in->is_x86_64 || in->trap_median_ns > 150.0)) {
        s_trap = notrap_ratio_score;
    }
    if (in->rdtsc_exiting_suspected && s_trap < 0.85) {
        s_trap = 0.85;
    }

    double win = in->observation_window_sec > 0.0 ? in->observation_window_sec : 1.0;
    double rate_1ms = (double)in->stall_count_gt_1ms / win;
    double rate_100us = (double)in->stall_count_gt_100us / win;
    double gap_term = clamp01((in->max_gap_ns - 100000.0) / 4900000.0);
    double s_jitter = clamp01(0.55 * clamp01(rate_1ms / 1.0) +
                              0.25 * clamp01(rate_100us / 10.0) +
                              0.20 * gap_term);
    if (in->steal_ticks_delta > 0 && s_jitter < 0.80) {
        s_jitter = 0.80;
    }

    double worst_ppm = fabs(in->rt_vs_mono_drift_ppm);
    if (fabs(in->max_checkpoint_drift_ppm) > worst_ppm) {
        worst_ppm = fabs(in->max_checkpoint_drift_ppm);
    }
    double s_drift = clamp01(worst_ppm / 100.0);

    double timing_vm = clamp01(0.75 * s_trap + 0.15 * s_jitter + 0.10 * s_drift);
    if (in->steal_ticks_delta > 0 && timing_vm < 0.70) {
        timing_vm = 0.70;
    }

    v.timing_trap_score = s_trap;
    v.timing_jitter_score = s_jitter;
    v.timing_drift_score = s_drift;
    v.timing_vm_score = timing_vm;
    v.anomaly_rdtsc_exiting_suspected = in->rdtsc_exiting_suspected;

    /* -------- Plane 2: Architectural (CPUID / macOS HV) -------- */
    double arch_vm = 0.0;
    if (in->env) {
        const platform_arch_info_t *a = &in->env->arch;
        if (a->hypervisor_present_bit || a->macos_hv_vmm_present) {
            arch_vm = 1.0;
        }
        if (strcmp(a->hypervisor_vendor, "none") != 0) {
            arch_vm = 1.0;
            snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "%s", a->hypervisor_vendor);
        }
    }
    v.arch_vm_score = arch_vm;

    /* -------- Plane 3: Platform / Hardware / Firmware Artifacts -------- */
    double hw_vm = 0.0;
    bool dmi_matched = false;
    if (in->env) {
        const hardware_signals_t *h = &in->env->hw;
        if (strcmp(h->dmi_vm_match, "none") != 0) {
            hw_vm += 0.45;
            dmi_matched = true;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "%s", h->dmi_vm_match);
            }
        }
        if (h->paravirt_clocksource) {
            hw_vm += 0.40;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "%s", h->clocksource);
            }
        }
        if (h->acpi_waet_present) {
            hw_vm += 0.40;
        }
        if (strcmp(h->acpi_oem_vm_match, "none") != 0) {
            hw_vm += 0.35;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "%s", h->acpi_oem_vm_match);
            }
        }
        if (h->virtio_device_count > 0) {
            hw_vm += 0.35;
        }
        if (h->qemu_fw_cfg_present) {
            hw_vm += 0.35;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "QEMU");
            }
        }
        if (strcmp(h->pci_vm_match, "none") != 0) {
            hw_vm += 0.35;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "%s", h->pci_vm_match);
            }
        }
        if (strcmp(h->pci_subsys_vm_match, "none") != 0) {
            hw_vm += 0.30;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "%s", h->pci_subsys_vm_match);
            }
        }
        if (h->windows_hv_guest_reg) {
            hw_vm += 0.45;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "Hyper-V");
            }
        }
        if (strcmp(h->block_vm_match, "none") != 0) {
            hw_vm += 0.25;
        }
        if (strcmp(h->mac_oui_match, "none") != 0 &&
            strstr(h->mac_oui_match, "Proxmox") == NULL) {
            hw_vm += 0.20;
        }
        if (!h->cpufreq_available && h->thermal_zone_count == 0 &&
            strcmp(h->clocksource, "mach_continuous") != 0 &&
            strcmp(h->clocksource, "qpc") != 0 &&
            strcmp(h->clocksource, "unavailable") != 0) {
            hw_vm += 0.15;
        }
    }
    hw_vm = clamp01(hw_vm);
    v.hardware_vm_score = hw_vm;

    double vm_fused = 0.40 * arch_vm + 0.35 * hw_vm + 0.25 * timing_vm;
    if (arch_vm >= 0.90 && vm_fused < 0.85) {
        vm_fused = 0.85;
    }
    if (hw_vm >= 0.80 && vm_fused < 0.80) {
        vm_fused = 0.80;
    }
    if (s_trap >= 0.85 && vm_fused < 0.78) {
        vm_fused = 0.78;
    }
    v.vm_confidence = clamp01(vm_fused);

    /* -------- Plane 4: Container / Namespace / Cgroup Isolation -------- */
    double cont = 0.0;
    bool has_explicit_marker = false;
    if (in->env) {
        const container_signals_t *c = &in->env->container;
        if (c->non_init_ns_count >= 4) {
            cont += 0.70;
        } else if (c->non_init_ns_count >= 3 && c->pid_ns_non_init) {
            cont += 0.65;
        } else if (c->non_init_ns_count >= 2) {
            cont += 0.50;
        } else if (c->pid_ns_non_init) {
            cont += 0.40;
        }

        if (c->uid_map_shifted) {
            cont += 0.25;
        }
        if (c->lxcfs_proc_mounts > 0) {
            cont += 0.25;
            snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime), "lxc");
        }
        if (c->root_is_overlay) {
            cont += 0.20;
        }
        if (c->has_dockerenv) {
            cont += 0.25;
            has_explicit_marker = true;
            snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime), "docker");
        }
        if (c->has_containerenv) {
            cont += 0.25;
            has_explicit_marker = true;
            snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime), "podman");
        }
        if (c->windows_container_detected) {
            cont += 0.75;
            has_explicit_marker = true;
            snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime), "windows_container");
        }
        if (strcmp(c->systemd_container, "none") != 0) {
            cont += 0.25;
            has_explicit_marker = true;
            snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime), "%s",
                     c->systemd_container);
        }
        if (strcmp(c->cgroup_hint, "none") != 0) {
            cont += 0.20;
            has_explicit_marker = true;
            if (strcmp(v.detected_container_runtime, "none") == 0) {
                snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime), "%s",
                         c->cgroup_hint);
            }
        }
        if (c->cpuset_restricted) {
            cont += 0.10;
        }
        if (c->seccomp_mode == 2) {
            cont += 0.10;
        }

        if (cont >= 0.55 && strcmp(v.detected_container_runtime, "none") == 0) {
            snprintf(v.detected_container_runtime, sizeof(v.detected_container_runtime),
                     "namespace_isolated");
        }

        if (s_trap >= 0.70 && in->env->arch.cpuid_supported &&
            (!in->env->arch.hypervisor_present_bit ||
             strcmp(in->env->arch.hypervisor_vendor, "none") == 0)) {
            v.anomaly_masked_hypervisor_cpuid = true;
            if (strcmp(v.detected_hypervisor, "none") == 0) {
                snprintf(v.detected_hypervisor, sizeof(v.detected_hypervisor), "masked_hypervisor");
            }
        }
        if ((arch_vm >= 0.80 || s_trap >= 0.70) && !dmi_matched) {
            v.anomaly_spoofed_or_stripped_dmi = true;
        }
        if (c->non_init_ns_count >= 3 && !has_explicit_marker) {
            v.anomaly_hidden_container_markers = true;
        }
        if (s_trap < 0.20 && s_jitter >= 0.70 && arch_vm == 0.0 && hw_vm < 0.30) {
            v.anomaly_noisy_host_contradiction = true;
        }
    }
    v.container_confidence = clamp01(cont);

    bool is_vm = (v.vm_confidence >= 0.55);
    bool is_cont = (v.container_confidence >= 0.55);

    if (is_vm && is_cont) {
        v.classification = "container_in_vm";
    } else if (is_vm) {
        v.classification = "vm";
    } else if (is_cont) {
        v.classification = "container";
    } else if (v.vm_confidence >= 0.35 && v.anomaly_noisy_host_contradiction) {
        v.classification = "inconclusive";
    } else {
        v.classification = "bare_metal";
    }

    return v;
}
