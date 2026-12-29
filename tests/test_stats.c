#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "../src/sha256.h"
#include "../src/stats.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int approx_eq(double a, double b, double eps) {
    return fabs(a - b) <= eps;
}

static void init_clean_env(env_signals_t *env) {
    memset(env, 0, sizeof(*env));
    snprintf(env->arch.hypervisor_vendor, sizeof(env->arch.hypervisor_vendor), "none");
    snprintf(env->hw.sys_vendor, sizeof(env->hw.sys_vendor), "Generic Hardware");
    snprintf(env->hw.product_name, sizeof(env->hw.product_name), "Workstation");
    snprintf(env->hw.bios_vendor, sizeof(env->hw.bios_vendor), "Generic BIOS");
    snprintf(env->hw.clocksource, sizeof(env->hw.clocksource), "tsc");
    snprintf(env->hw.dmi_vm_match, sizeof(env->hw.dmi_vm_match), "none");
    snprintf(env->hw.pci_vm_match, sizeof(env->hw.pci_vm_match), "none");
    snprintf(env->hw.pci_subsys_vm_match, sizeof(env->hw.pci_subsys_vm_match), "none");
    snprintf(env->hw.mac_oui_match, sizeof(env->hw.mac_oui_match), "none");
    snprintf(env->hw.block_vm_match, sizeof(env->hw.block_vm_match), "none");
    snprintf(env->hw.acpi_oem_vm_match, sizeof(env->hw.acpi_oem_vm_match), "none");
    env->hw.thermal_zone_count = 4;
    env->hw.cpufreq_available = true;
    env->arch.cpuid_supported = true;
    snprintf(env->container.systemd_container, sizeof(env->container.systemd_container), "none");
    snprintf(env->container.cgroup_hint, sizeof(env->container.cgroup_hint), "none");
    env->container.namespaces_checked = 5;
    env->container.non_init_ns_count = 0;
    env->container.present_cpu_count = 12;
    env->container.affinity_cpu_count = 12;
}

static void test_stats_basic(void) {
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
    assert(approx_eq(s.stddev_val, 29.011491975882, 1e-6));
    assert(s.outlier_count_3sigma == 0);
    assert(approx_eq(data[0], 100.0, 1e-9));
}

static void test_stats_outliers(void) {
    double data[20];
    for (int i = 0; i < 19; ++i) {
        data[i] = 10.0;
    }
    data[19] = 1000.0;

    stats_summary_t s;
    assert(stats_compute(data, 20, &s) == 0);
    assert(s.outlier_count_3sigma == 1);
}

static void test_heuristic_buckets(void) {
    heuristic_result_t bm = heuristic_evaluate(1.5, 15.0, 0, 0, 42000.0, 0.05, 0.1);
    assert(strcmp(bm.classification_hypothesis, "bare_metal_like") == 0);

    heuristic_result_t vm_idle = heuristic_evaluate(22.0, 5.0, 0, 0, 200000.0, 1.5, 2.0);
    assert(strcmp(vm_idle.classification_hypothesis, "vm_like") == 0);
    assert(vm_idle.confidence_score >= 0.65);

    heuristic_result_t inc = heuristic_evaluate(1.2, 15.0, 300, 30, 8000000.0, 0.5, 1.0);
    assert(strcmp(inc.classification_hypothesis, "inconclusive") == 0);
}

static void test_multiplane_quadrants_and_anomalies(void) {
    env_signals_t env;
    detection_inputs_t in;

    /* 1. Bare metal */
    init_clean_env(&env);
    memset(&in, 0, sizeof(in));
    in.is_x86_64 = true;
    in.trap_median_ns = 55.0;
    in.trap_minus_notrap_ns = 35.0;
    in.trap_median_ratio = 4.5;
    in.trap_to_notrap_ratio = 2.8;
    in.observation_window_sec = 5.0;
    in.env = &env;
    detection_verdict_t v_bm = detection_evaluate(&in);
    assert(strcmp(v_bm.classification, "bare_metal") == 0);
    assert(v_bm.vm_confidence < 0.25);
    assert(v_bm.container_confidence < 0.25);

    /* 2. Container on bare metal (marker-free OCI LXC) */
    init_clean_env(&env);
    env.container.non_init_ns_count = 5;
    env.container.pid_ns_non_init = true;
    env.container.user_ns_non_init = true;
    env.container.uid_map_shifted = true;
    env.container.lxcfs_proc_mounts = 10;
    env.container.cpuset_restricted = true;
    env.container.seccomp_mode = 2;
    in.env = &env;
    detection_verdict_t v_lxc = detection_evaluate(&in);
    assert(strcmp(v_lxc.classification, "container") == 0);
    assert(v_lxc.container_confidence >= 0.90);
    assert(v_lxc.vm_confidence < 0.25);
    assert(v_lxc.anomaly_hidden_container_markers == true);
    assert(strcmp(v_lxc.detected_container_runtime, "lxc") == 0);

    /* 3. Idle KVM VM */
    init_clean_env(&env);
    env.arch.hypervisor_present_bit = true;
    snprintf(env.arch.hypervisor_vendor, sizeof(env.arch.hypervisor_vendor), "KVMKVMKVM");
    snprintf(env.hw.dmi_vm_match, sizeof(env.hw.dmi_vm_match), "QEMU");
    snprintf(env.hw.clocksource, sizeof(env.hw.clocksource), "kvm-clock");
    env.hw.paravirt_clocksource = true;
    env.hw.acpi_waet_present = true;
    env.hw.virtio_device_count = 4;
    env.hw.thermal_zone_count = 0;
    env.hw.cpufreq_available = false;
    in.trap_median_ns = 900.0;
    in.trap_minus_notrap_ns = 860.0;
    in.trap_median_ratio = 22.0;
    in.trap_to_notrap_ratio = 25.0;
    in.env = &env;
    detection_verdict_t v_vm = detection_evaluate(&in);
    assert(strcmp(v_vm.classification, "vm") == 0);
    assert(v_vm.vm_confidence >= 0.85);
    assert(v_vm.container_confidence < 0.20);
    assert(strcmp(v_vm.detected_hypervisor, "KVMKVMKVM") == 0);

    /* 4. Privileged marker-free nested container inside VM */
    env.container.non_init_ns_count = 3;
    env.container.pid_ns_non_init = true;
    detection_verdict_t v_priv_nested = detection_evaluate(&in);
    assert(strcmp(v_priv_nested.classification, "container_in_vm") == 0);
    assert(v_priv_nested.container_confidence >= 0.60);
    assert(v_priv_nested.anomaly_hidden_container_markers == true);

    /* 5. Hardened stealth VM: CPUID masked + DMI spoofed, caught by timing + ACPI WAET + PCI subsys */
    init_clean_env(&env);
    env.arch.hypervisor_present_bit = false;
    env.hw.acpi_waet_present = true;
    snprintf(env.hw.pci_subsys_vm_match, sizeof(env.hw.pci_subsys_vm_match), "RedHat/VirtIO(0x1af4)");
    env.hw.thermal_zone_count = 0;
    env.hw.cpufreq_available = false;
    in.trap_median_ns = 1100.0;
    in.trap_minus_notrap_ns = 1060.0;
    in.trap_median_ratio = 35.0;
    in.trap_to_notrap_ratio = 40.0;
    in.rdtsc_exiting_suspected = true;
    in.env = &env;
    detection_verdict_t v_stealth = detection_evaluate(&in);
    assert(strcmp(v_stealth.classification, "vm") == 0);
    assert(v_stealth.vm_confidence >= 0.78);
    assert(v_stealth.anomaly_masked_hypervisor_cpuid == true);
    assert(v_stealth.anomaly_spoofed_or_stripped_dmi == true);
    assert(v_stealth.anomaly_rdtsc_exiting_suspected == true);

    /* 6. Windows Server Container inside Hyper-V */
    init_clean_env(&env);
    snprintf(env.hw.clocksource, sizeof(env.hw.clocksource), "qpc");
    env.arch.hypervisor_present_bit = true;
    snprintf(env.arch.hypervisor_vendor, sizeof(env.arch.hypervisor_vendor), "Microsoft Hv");
    env.hw.windows_hv_guest_reg = true;
    env.container.windows_container_detected = true;
    in.rdtsc_exiting_suspected = false;
    in.env = &env;
    detection_verdict_t v_win = detection_evaluate(&in);
    assert(strcmp(v_win.classification, "container_in_vm") == 0);
    assert(strcmp(v_win.detected_hypervisor, "Microsoft Hv") == 0);
    assert(strcmp(v_win.detected_container_runtime, "windows_container") == 0);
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
    test_multiplane_quadrants_and_anomalies();
    test_sha256_nist_vector();
    printf("All unit tests passed.\n");
    return 0;
}
