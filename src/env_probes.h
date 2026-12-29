#ifndef TIMING_BENCH_ENV_PROBES_H
#define TIMING_BENCH_ENV_PROBES_H

#include "platform.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char sys_vendor[128];
    char product_name[128];
    char bios_vendor[128];
    char clocksource[64];
    char dmi_vm_match[64];
    char pci_vm_match[64];
    char pci_subsys_vm_match[64];
    char mac_oui_match[64];
    char block_vm_match[64];
    char acpi_oem_vm_match[64];
    int virtio_device_count;
    int thermal_zone_count;
    int pci_device_count;
    int pci_unique_vendors;
    int acpi_table_count;
    bool acpi_waet_present;
    bool qemu_fw_cfg_present;
    bool cpufreq_available;
    bool paravirt_clocksource;
    bool devicetree_vm_match;
    bool windows_hv_guest_reg;
} hardware_signals_t;

typedef struct {
    int namespaces_checked;
    int non_init_ns_count;
    bool pid_ns_non_init;
    bool uts_ns_non_init;
    bool ipc_ns_non_init;
    bool user_ns_non_init;
    bool cgroup_ns_non_init;

    bool uid_map_shifted;
    uint64_t uid_map_host_start;
    uint64_t uid_map_length;

    int lxcfs_proc_mounts;
    bool root_is_overlay;
    bool has_dockerenv;
    bool has_containerenv;
    bool windows_container_detected;
    char systemd_container[64];
    char cgroup_hint[64];

    int present_cpu_count;
    int affinity_cpu_count;
    bool cpuset_restricted;
    int seccomp_mode;
} container_signals_t;

typedef struct {
    platform_arch_info_t arch;
    hardware_signals_t hw;
    container_signals_t container;
} env_signals_t;

/*
 * Collects architectural (CPUID/sysctl), hardware/firmware (DMI/SMBIOS, ACPI WAET/OEM,
 * PCI vendor & subsystem IDs, VirtIO, qemu_fw_cfg, clocksource, MAC OUI, block models,
 * thermal), and container/namespace (PROC_*_INIT_INO, uid_map, mountinfo, cgroup,
 * cpuset, seccomp, Windows container registry) signals.
 * Call BEFORE pinning the process to a single CPU so affinity_cpu_count reflects cpuset.
 */
void env_collect_signals(env_signals_t *out, bool cpufreq_available);

#endif /* TIMING_BENCH_ENV_PROBES_H */
