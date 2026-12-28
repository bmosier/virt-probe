#include "env_probes.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <sched.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#endif

static void trim_ws(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static bool read_first_line(const char *path, char *buf, size_t len) {
    if (!buf || len == 0) {
        return false;
    }
    buf[0] = '\0';
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    bool ok = (fgets(buf, (int)len, fp) != NULL);
    fclose(fp);
    if (ok) {
        trim_ws(buf);
    }
    return ok && buf[0] != '\0';
}

static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static bool str_prefix_ci(const char *s, const char *prefix) {
    if (!s || !prefix) {
        return false;
    }
    while (*prefix) {
        if (!*s || tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) {
            return false;
        }
        ++s;
        ++prefix;
    }
    return true;
}

static void match_vm_string(const char *src, char *out, size_t out_len) {
    static const struct {
        const char *needle;
        const char *label;
    } patterns[] = {
        {"qemu", "QEMU"},
        {"kvm", "KVM"},
        {"bochs", "Bochs/QEMU"},
        {"seabios", "SeaBIOS/QEMU"},
        {"ovmf", "OVMF/QEMU"},
        {"edk ii", "OVMF/QEMU"},
        {"proxmox", "Proxmox/KVM"},
        {"vmware", "VMware"},
        {"virtualbox", "VirtualBox"},
        {"vbox", "VirtualBox"},
        {"innotek", "VirtualBox"},
        {"oracle", "VirtualBox/OCI"},
        {"xen", "Xen"},
        {"virtual machine", "Hyper-V/VM"},
        {"hyper-v", "Hyper-V"},
        {"parallels", "Parallels"},
        {"bhyve", "bhyve"},
        {"google compute engine", "GCE/KVM"},
        {"amazon ec2", "AWS/Nitro"},
        {"openstack", "OpenStack/KVM"},
        {"digitalocean", "DigitalOcean/KVM"},
        {"virtualmac", "Apple Virtualization"}
    };

    if (strcmp(out, "none") != 0) {
        return;
    }
    for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); ++i) {
        if (str_contains_ci(src, patterns[i].needle)) {
            snprintf(out, out_len, "%s", patterns[i].label);
            return;
        }
    }
}

#if defined(__linux__)
static int count_dir_entries_prefix(const char *dir_path, const char *prefix) {
    DIR *d = opendir(dir_path);
    if (!d) {
        return 0;
    }
    int count = 0;
    size_t plen = prefix ? strlen(prefix) : 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        if (!prefix || strncmp(ent->d_name, prefix, plen) == 0) {
            ++count;
        }
    }
    closedir(d);
    return count;
}

static int parse_cpu_range_count(const char *spec) {
    /* Parses Linux CPU list syntax like "0-11" or "0,2-3,7" */
    int total = 0;
    const char *p = spec;
    while (*p) {
        while (*p == ' ' || *p == ',') {
            ++p;
        }
        if (!isdigit((unsigned char)*p)) {
            break;
        }
        char *end = NULL;
        long a = strtol(p, &end, 10);
        p = end;
        if (*p == '-') {
            ++p;
            long b = strtol(p, &end, 10);
            p = end;
            if (b >= a) {
                total += (int)(b - a + 1);
            }
        } else {
            total += 1;
        }
    }
    return total;
}

static void scan_pci_vm_vendors(char *out, size_t out_len) {
    DIR *d = opendir("/sys/bus/pci/devices");
    if (!d) {
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char vpath[320];
        snprintf(vpath, sizeof(vpath), "/sys/bus/pci/devices/%s/vendor", ent->d_name);
        char vbuf[32];
        if (!read_first_line(vpath, vbuf, sizeof(vbuf))) {
            continue;
        }
        if (str_contains_ci(vbuf, "0x1af4")) {
            snprintf(out, out_len, "RedHat/VirtIO(0x1af4)");
            break;
        } else if (str_contains_ci(vbuf, "0x1b36")) {
            snprintf(out, out_len, "QEMU(0x1b36)");
            break;
        } else if (str_contains_ci(vbuf, "0x15ad")) {
            snprintf(out, out_len, "VMware(0x15ad)");
            break;
        } else if (str_contains_ci(vbuf, "0x80ee")) {
            snprintf(out, out_len, "VirtualBox(0x80ee)");
            break;
        } else if (str_contains_ci(vbuf, "0x1414")) {
            snprintf(out, out_len, "Hyper-V(0x1414)");
            break;
        } else if (str_contains_ci(vbuf, "0x5853")) {
            snprintf(out, out_len, "Xen(0x5853)");
            break;
        }
    }
    closedir(d);
}

static void scan_mac_ouis(char *out, size_t out_len) {
    static const struct {
        const char *prefix;
        const char *label;
    } ouis[] = {
        {"bc:24:11", "Proxmox(bc:24:11)"},
        {"52:54:00", "QEMU/KVM(52:54:00)"},
        {"00:0c:29", "VMware(00:0c:29)"},
        {"00:50:56", "VMware(00:50:56)"},
        {"08:00:27", "VirtualBox(08:00:27)"},
        {"00:15:5d", "Hyper-V(00:15:5d)"},
        {"00:16:3e", "Xen(00:16:3e)"}
    };

    DIR *d = opendir("/sys/class/net");
    if (!d) {
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.' || strcmp(ent->d_name, "lo") == 0) {
            continue;
        }
        char apath[320];
        snprintf(apath, sizeof(apath), "/sys/class/net/%s/address", ent->d_name);
        char abuf[64];
        if (!read_first_line(apath, abuf, sizeof(abuf))) {
            continue;
        }
        for (size_t i = 0; i < sizeof(ouis) / sizeof(ouis[0]); ++i) {
            if (str_prefix_ci(abuf, ouis[i].prefix)) {
                snprintf(out, out_len, "%s", ouis[i].label);
                closedir(d);
                return;
            }
        }
    }
    closedir(d);
}

static void scan_block_models(char *out, size_t out_len) {
    DIR *d = opendir("/sys/class/block");
    if (!d) {
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char mpath[320];
        snprintf(mpath, sizeof(mpath), "/sys/class/block/%s/device/model", ent->d_name);
        char mbuf[128];
        if (read_first_line(mpath, mbuf, sizeof(mbuf))) {
            match_vm_string(mbuf, out, out_len);
            if (strcmp(out, "none") != 0) {
                break;
            }
        }
    }
    closedir(d);
}

static bool check_ns_non_init(const char *path, uint64_t expected_init_ino, bool *checked) {
    char linkbuf[128];
    ssize_t n = readlink(path, linkbuf, sizeof(linkbuf) - 1);
    if (n <= 0) {
        return false;
    }
    linkbuf[n] = '\0';
    char *lb = strchr(linkbuf, '[');
    if (!lb) {
        return false;
    }
    unsigned long long ino = 0;
    if (sscanf(lb + 1, "%llu", &ino) != 1) {
        return false;
    }
    if (checked) {
        *checked = true;
    }
    return (uint64_t)ino != expected_init_ino;
}
#endif

static void collect_hardware_signals(hardware_signals_t *hw, bool cpufreq_available) {
    memset(hw, 0, sizeof(*hw));
    snprintf(hw->sys_vendor, sizeof(hw->sys_vendor), "unavailable");
    snprintf(hw->product_name, sizeof(hw->product_name), "unavailable");
    snprintf(hw->bios_vendor, sizeof(hw->bios_vendor), "unavailable");
    snprintf(hw->clocksource, sizeof(hw->clocksource), "unavailable");
    snprintf(hw->dmi_vm_match, sizeof(hw->dmi_vm_match), "none");
    snprintf(hw->pci_vm_match, sizeof(hw->pci_vm_match), "none");
    snprintf(hw->mac_oui_match, sizeof(hw->mac_oui_match), "none");
    snprintf(hw->block_vm_match, sizeof(hw->block_vm_match), "none");
    hw->cpufreq_available = cpufreq_available;

#if defined(__linux__)
    char tmp[128];
    if (read_first_line("/sys/class/dmi/id/sys_vendor", tmp, sizeof(tmp))) {
        snprintf(hw->sys_vendor, sizeof(hw->sys_vendor), "%s", tmp);
        match_vm_string(tmp, hw->dmi_vm_match, sizeof(hw->dmi_vm_match));
    }
    if (read_first_line("/sys/class/dmi/id/product_name", tmp, sizeof(tmp))) {
        snprintf(hw->product_name, sizeof(hw->product_name), "%s", tmp);
        match_vm_string(tmp, hw->dmi_vm_match, sizeof(hw->dmi_vm_match));
    }
    if (read_first_line("/sys/class/dmi/id/bios_vendor", tmp, sizeof(tmp))) {
        snprintf(hw->bios_vendor, sizeof(hw->bios_vendor), "%s", tmp);
        match_vm_string(tmp, hw->dmi_vm_match, sizeof(hw->dmi_vm_match));
    }
    if (read_first_line("/sys/devices/system/clocksource/clocksource0/current_clocksource",
                        tmp, sizeof(tmp))) {
        snprintf(hw->clocksource, sizeof(hw->clocksource), "%.63s", tmp);
        if (str_contains_ci(tmp, "kvm") || str_contains_ci(tmp, "xen") ||
            str_contains_ci(tmp, "hyperv") || str_contains_ci(tmp, "vmware")) {
            hw->paravirt_clocksource = true;
        }
    }
    if (read_first_line("/sys/firmware/devicetree/base/compatible", tmp, sizeof(tmp))) {
        char dt_match[64] = "none";
        match_vm_string(tmp, dt_match, sizeof(dt_match));
        if (strcmp(dt_match, "none") != 0) {
            hw->devicetree_vm_match = true;
            if (strcmp(hw->dmi_vm_match, "none") == 0) {
                snprintf(hw->dmi_vm_match, sizeof(hw->dmi_vm_match), "%s", dt_match);
            }
        }
    }

    hw->virtio_device_count = count_dir_entries_prefix("/sys/bus/virtio/devices", "virtio");
    hw->thermal_zone_count = count_dir_entries_prefix("/sys/class/thermal", "thermal_zone");
    scan_pci_vm_vendors(hw->pci_vm_match, sizeof(hw->pci_vm_match));
    scan_mac_ouis(hw->mac_oui_match, sizeof(hw->mac_oui_match));
    scan_block_models(hw->block_vm_match, sizeof(hw->block_vm_match));
#elif defined(__APPLE__)
    snprintf(hw->sys_vendor, sizeof(hw->sys_vendor), "Apple Inc.");
    size_t sz = sizeof(hw->product_name);
    if (sysctlbyname("hw.model", hw->product_name, &sz, NULL, 0) == 0 && hw->product_name[0]) {
        hw->product_name[sizeof(hw->product_name) - 1] = '\0';
        trim_ws(hw->product_name);
        match_vm_string(hw->product_name, hw->dmi_vm_match, sizeof(hw->dmi_vm_match));
    }
    snprintf(hw->clocksource, sizeof(hw->clocksource), "mach_continuous");
#endif
}

static void collect_container_signals(container_signals_t *c) {
    memset(c, 0, sizeof(*c));
    snprintf(c->systemd_container, sizeof(c->systemd_container), "none");
    snprintf(c->cgroup_hint, sizeof(c->cgroup_hint), "none");

#if defined(__linux__)
    /* 1. Linux compile-time initial namespace inode invariants (include/linux/proc_ns.h) */
    const uint64_t PROC_CGROUP_INIT_INO = 0xEFFFFFFBULL; /* 4026531835 */
    const uint64_t PROC_PID_INIT_INO    = 0xEFFFFFFCULL; /* 4026531836 */
    const uint64_t PROC_USER_INIT_INO   = 0xEFFFFFFDULL; /* 4026531837 */
    const uint64_t PROC_UTS_INIT_INO    = 0xEFFFFFFEULL; /* 4026531838 */
    const uint64_t PROC_IPC_INIT_INO    = 0xEFFFFFFFULL; /* 4026531839 */

    bool chk = false;
    if ((chk = false, c->pid_ns_non_init = check_ns_non_init("/proc/self/ns/pid", PROC_PID_INIT_INO, &chk)), chk) {
        ++c->namespaces_checked;
        if (c->pid_ns_non_init) ++c->non_init_ns_count;
    }
    if ((chk = false, c->uts_ns_non_init = check_ns_non_init("/proc/self/ns/uts", PROC_UTS_INIT_INO, &chk)), chk) {
        ++c->namespaces_checked;
        if (c->uts_ns_non_init) ++c->non_init_ns_count;
    }
    if ((chk = false, c->ipc_ns_non_init = check_ns_non_init("/proc/self/ns/ipc", PROC_IPC_INIT_INO, &chk)), chk) {
        ++c->namespaces_checked;
        if (c->ipc_ns_non_init) ++c->non_init_ns_count;
    }
    if ((chk = false, c->user_ns_non_init = check_ns_non_init("/proc/self/ns/user", PROC_USER_INIT_INO, &chk)), chk) {
        ++c->namespaces_checked;
        if (c->user_ns_non_init) ++c->non_init_ns_count;
    }
    if ((chk = false, c->cgroup_ns_non_init = check_ns_non_init("/proc/self/ns/cgroup", PROC_CGROUP_INIT_INO, &chk)), chk) {
        ++c->namespaces_checked;
        if (c->cgroup_ns_non_init) ++c->non_init_ns_count;
    }

    /* 2. User namespace UID mapping (/proc/self/uid_map) */
    FILE *fp = fopen("/proc/self/uid_map", "r");
    if (fp) {
        unsigned long long inside = 0, outside = 0, length = 0;
        if (fscanf(fp, "%llu %llu %llu", &inside, &outside, &length) == 3) {
            c->uid_map_host_start = (uint64_t)outside;
            c->uid_map_length = (uint64_t)length;
            if (outside > 0ULL || length < 4294967295ULL) {
                c->uid_map_shifted = true;
            }
        }
        fclose(fp);
    }

    /* 3. Mount topology (/proc/self/mountinfo): lxcfs over /proc/ paths and overlay root */
    fp = fopen("/proc/self/mountinfo", "r");
    if (fp) {
        char line[1024];
        while (fgets(line, sizeof(line), fp)) {
            /* Format: id parent major:minor root mountpoint opts ... - fstype source superopts */
            char mountpoint[256] = "";
            char *sep = strstr(line, " - ");
            if (!sep) {
                continue;
            }
            char fstype[64] = "";
            char source[128] = "";
            sscanf(sep + 3, "%63s %127s", fstype, source);
            /* Field 5 is mountpoint */
            int f_id = 0, f_par = 0;
            char f_majmin[32] = "", f_root[256] = "";
            if (sscanf(line, "%d %d %31s %255s %255s", &f_id, &f_par, f_majmin, f_root, mountpoint) == 5) {
                if (strcmp(mountpoint, "/") == 0 &&
                    (strcmp(fstype, "overlay") == 0 || strcmp(fstype, "fuse-overlayfs") == 0)) {
                    c->root_is_overlay = true;
                }
                if (strncmp(mountpoint, "/proc/", 6) == 0 &&
                    (str_contains_ci(fstype, "lxcfs") || str_contains_ci(source, "lxcfs"))) {
                    ++c->lxcfs_proc_mounts;
                }
            }
        }
        fclose(fp);
    }

    /* 4. Runtime marker files & cgroup path */
    struct stat st;
    c->has_dockerenv = (stat("/.dockerenv", &st) == 0);
    c->has_containerenv = (stat("/run/.containerenv", &st) == 0);

    char tmp[128];
    if (read_first_line("/run/systemd/container", tmp, sizeof(tmp))) {
        snprintf(c->systemd_container, sizeof(c->systemd_container), "%.63s", tmp);
    }

    fp = fopen("/proc/1/cgroup", "r");
    if (!fp) {
        fp = fopen("/proc/self/cgroup", "r");
    }
    if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            if (str_contains_ci(line, "docker")) {
                snprintf(c->cgroup_hint, sizeof(c->cgroup_hint), "docker");
                break;
            } else if (str_contains_ci(line, "kubepods")) {
                snprintf(c->cgroup_hint, sizeof(c->cgroup_hint), "kubernetes");
                break;
            } else if (str_contains_ci(line, "libpod") || str_contains_ci(line, "podman")) {
                snprintf(c->cgroup_hint, sizeof(c->cgroup_hint), "podman");
                break;
            } else if (str_contains_ci(line, "/lxc") || str_contains_ci(line, "lxc.payload")) {
                snprintf(c->cgroup_hint, sizeof(c->cgroup_hint), "lxc");
                break;
            } else if (str_contains_ci(line, "machine.slice")) {
                snprintf(c->cgroup_hint, sizeof(c->cgroup_hint), "systemd-nspawn");
                break;
            }
        }
        fclose(fp);
    }

    /* 5. CPU present vs allowed affinity (catches cgroup cpuset confinement) */
    if (read_first_line("/sys/devices/system/cpu/present", tmp, sizeof(tmp))) {
        c->present_cpu_count = parse_cpu_range_count(tmp);
    }
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(0, sizeof(mask), &mask) == 0) {
        int allowed = 0;
        for (int i = 0; i < CPU_SETSIZE; ++i) {
            if (CPU_ISSET(i, &mask)) {
                ++allowed;
            }
        }
        c->affinity_cpu_count = allowed;
    }
    if (c->present_cpu_count > 0 && c->affinity_cpu_count > 0 &&
        c->affinity_cpu_count < c->present_cpu_count) {
        c->cpuset_restricted = true;
    }

    /* 6. Seccomp filter mode from /proc/self/status */
    fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "Seccomp:", 8) == 0) {
                int mode = 0;
                if (sscanf(line + 8, "%d", &mode) == 1) {
                    c->seccomp_mode = mode;
                }
                break;
            }
        }
        fclose(fp);
    }
#endif
}

void env_collect_signals(env_signals_t *out, bool cpufreq_available) {
    memset(out, 0, sizeof(*out));
    platform_query_arch_info(&out->arch);
    collect_hardware_signals(&out->hw, cpufreq_available);
    collect_container_signals(&out->container);
}
