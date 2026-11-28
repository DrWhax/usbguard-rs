// SPDX-License-Identifier: GPL-2.0-or-later
//
// Standalone HID-BPF loader for usbguard-rs (`usbguard-hid-bpf`).
// Kept separate from `usbguard-daemon` so the core daemon needs zero CAP_BPF.

#define _DEFAULT_SOURCE /* flock(), usleep() */
#define _POSIX_C_SOURCE 200809L

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEFAULT_BPF_OBJ "/usr/lib/usbguard-rs/hid_keyboard_guard.bpf.o"
#define PIN_DIR         "/sys/fs/bpf/usbguard-rs"
#define VMLINUX_BTF     "/sys/kernel/btf/vmlinux"

/* HID bus probe gate (closes the udev attach race, see docs/security.md):
 * with /sys/bus/hid/drivers_autoprobe = 0, a new HID device is created but NO driver
 * (hid-generic / hid-input / hidraw) binds, so it cannot emit input events. The udev
 * rule then runs `usbguard-hid-bpf probe <dev>`, which attaches the guard if the
 * device needs one and only then binds a driver via /sys/bus/hid/drivers_probe. */
#define HID_BUS_DIR       "/sys/bus/hid"
#define HID_AUTOPROBE     HID_BUS_DIR "/drivers_autoprobe"
#define HID_DRIVERS_PROBE HID_BUS_DIR "/drivers_probe"
#define RUN_DIR           "/run/usbguard-hid-bpf"
#define GATE_FLAG         RUN_DIR "/gate"
#define LOCK_FILE         RUN_DIR "/lock"

static void usage(void)
{
    printf("usbguard-hid-bpf <COMMAND> [OPTIONS]\n\n"
           "Commands:\n"
           "  attach <hid_dev|id> [--bpf <obj>] [--force]  Attach keyboard guard to a HID device\n"
           "  detach <hid_dev|id>                          Detach and unpin guard for a HID device\n"
           "  probe <hid_dev> [--bpf <obj>]                udev hook: guard if needed, then bind a driver\n"
           "  gate on|off                                  Enable/disable the HID bus probe gate\n"
           "  supported                                    Exit 0 if the kernel supports HID-BPF struct_ops\n"
           "  status                                       Show BTF readiness, gate state and pinned guards\n");
}

/* Parses either a numeric HID ID ("7") or sysfs HID device name ("0003:0424:284C.0007"). */
static int parse_hid_id(const char *arg, int *out_id)
{
    if (!arg || !*arg)
        return -1;

    const char *dot = strrchr(arg, '.');
    const char *num = dot ? (dot + 1) : arg;
    int base = dot ? 16 : 10;

    if (!*num)
        return -1;
    for (const char *p = num; *p; p++) {
        if (base == 16 ? !isxdigit((unsigned char)*p) : !isdigit((unsigned char)*p))
            return -1;
    }

    errno = 0;
    char *end = NULL;
    long v = strtol(num, &end, base);
    if (errno != 0 || !end || *end != '\0' || v <= 0 || v > INT_MAX)
        return -1;

    *out_id = (int)v;
    return 0;
}

static int read_small_file(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
    return 0;
}

/* Strictly validates a sysfs HID device name "BBBB:VVVV:PPPP.IIII" (uppercase hex,
 * instance id 4-8 digits). Rejects anything else so the name can be used safely in
 * sysfs paths and written to drivers_probe. */
static bool valid_hid_dev_name(const char *name)
{
    if (!name)
        return false;
    size_t n = strlen(name);
    if (n < 19 || n > 23)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (i == 4 || i == 9) {
            if (c != ':')
                return false;
        } else if (i == 14) {
            if (c != '.')
                return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

/* Safety check: returns true if the HID device's parent USB interface is an explicit
 * boot keyboard (03:01:01) so automatic udev rules never block a real keyboard. */
static bool is_usb_boot_keyboard(const char *hid_dev_name)
{
    if (!valid_hid_dev_name(hid_dev_name))
        return false;

    char p_cls[PATH_MAX], p_sub[PATH_MAX], p_pro[PATH_MAX];
    char cls[16], sub[16], pro[16];
    snprintf(p_cls, sizeof(p_cls), "/sys/bus/hid/devices/%s/../bInterfaceClass", hid_dev_name);
    snprintf(p_sub, sizeof(p_sub), "/sys/bus/hid/devices/%s/../bInterfaceSubClass", hid_dev_name);
    snprintf(p_pro, sizeof(p_pro), "/sys/bus/hid/devices/%s/../bInterfaceProtocol", hid_dev_name);

    if (read_small_file(p_cls, cls, sizeof(cls)) != 0 ||
        read_small_file(p_sub, sub, sizeof(sub)) != 0 ||
        read_small_file(p_pro, pro, sizeof(pro)) != 0)
        return false;

    return strcmp(cls, "03") == 0 && strcmp(sub, "01") == 0 && strcmp(pro, "01") == 0;
}

static int ensure_pin_dir(void)
{
    struct stat st;
    if (stat(PIN_DIR, &st) == 0) {
        if (S_ISDIR(st.st_mode))
            return 0;
        fprintf(stderr, "error: %s exists and is not a directory\n", PIN_DIR);
        return -1;
    }
    if (mkdir(PIN_DIR, 0700) != 0) {
        fprintf(stderr, "error: mkdir(%s) failed: %s (is bpffs mounted at /sys/fs/bpf?)\n",
                PIN_DIR, strerror(errno));
        return -1;
    }
    return 0;
}

/* Loads the guard object, binds it to `hid_id`, and pins the link. Returns 0 on success. */
static int attach_guard(int hid_id, const char *bpf_path)
{
    if (access(VMLINUX_BTF, R_OK) != 0) {
        fprintf(stderr,
                "error: %s not found; kernel must be built with CONFIG_DEBUG_INFO_BTF=y and CONFIG_HID_BPF=y\n",
                VMLINUX_BTF);
        return -1;
    }

    if (ensure_pin_dir() != 0)
        return -1;

    char pin_path[PATH_MAX];
    snprintf(pin_path, sizeof(pin_path), "%s/hid_%d", PIN_DIR, hid_id);

    /* Remove any stale pin before attaching fresh link. */
    (void)unlink(pin_path);

    struct bpf_object *obj = bpf_object__open_file(bpf_path, NULL);
    int err = libbpf_get_error(obj);
    if (err) {
        fprintf(stderr, "error: failed to open %s: %s\n", bpf_path, strerror(-err));
        return -1;
    }

    struct bpf_map *ops_map = bpf_object__find_map_by_name(obj, "usbguard_keyboard_guard");
    if (!ops_map) {
        fprintf(stderr, "error: struct_ops map 'usbguard_keyboard_guard' not found in %s\n", bpf_path);
        bpf_object__close(obj);
        return -1;
    }

    size_t val_sz = 0;
    void *init_val = bpf_map__initial_value(ops_map, &val_sz);
    if (!init_val || val_sz < sizeof(int)) {
        fprintf(stderr, "error: unable to access struct_ops initial value\n");
        bpf_object__close(obj);
        return -1;
    }

    /* Per linux/hid_bpf.h, `int hid_id` is guaranteed to be the first field of `struct hid_bpf_ops`. */
    memcpy(init_val, &hid_id, sizeof(int));

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "error: bpf_object__load failed: %s\n", strerror(-err));
        bpf_object__close(obj);
        return -1;
    }

    struct bpf_link *link = bpf_map__attach_struct_ops(ops_map);
    err = libbpf_get_error(link);
    if (err) {
        fprintf(stderr, "error: attach_struct_ops(hid_id=%d) failed: %s\n", hid_id, strerror(-err));
        bpf_object__close(obj);
        return -1;
    }

    err = bpf_link__pin(link, pin_path);
    if (err) {
        fprintf(stderr, "error: bpf_link__pin(%s) failed: %s\n", pin_path, strerror(-err));
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return -1;
    }

    printf("attached HID-BPF keyboard guard to hid_id=%d (pinned at %s)\n", hid_id, pin_path);
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return 0;
}

static int cmd_attach(int argc, char **argv)
{
    if (argc < 1) {
        usage();
        return 1;
    }

    const char *target = argv[0];
    const char *bpf_path = DEFAULT_BPF_OBJ;
    bool force = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bpf") == 0 && i + 1 < argc) {
            bpf_path = argv[++i];
        } else if (strcmp(argv[i], "--force") == 0) {
            force = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 1;
        }
    }

    int hid_id = 0;
    if (parse_hid_id(target, &hid_id) != 0) {
        fprintf(stderr, "error: invalid HID device/id '%s'\n", target);
        return 1;
    }

    if (!force && is_usb_boot_keyboard(target)) {
        fprintf(stderr,
                "refusing to attach keyboard blocker to USB boot keyboard %s (pass --force to override)\n",
                target);
        return 1;
    }

    return attach_guard(hid_id, bpf_path) == 0 ? 0 : 1;
}

static int write_sysfs(const char *path, const char *value)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t len = strlen(value);
    ssize_t w = write(fd, value, len);
    int saved = errno;
    close(fd);
    errno = saved;
    return (w == (ssize_t)len) ? 0 : -1;
}

static bool hid_is_bound(const char *name)
{
    char p[PATH_MAX];
    snprintf(p, sizeof(p), HID_BUS_DIR "/devices/%s/driver", name);
    struct stat st;
    return lstat(p, &st) == 0;
}

/* Explicitly binds a driver to an (unbound) HID device, regardless of autoprobe. */
static int hid_bind(const char *name)
{
    if (hid_is_bound(name))
        return 0;
    if (write_sysfs(HID_DRIVERS_PROBE, name) != 0 && !hid_is_bound(name)) {
        fprintf(stderr, "error: binding %s via %s failed: %s\n", name, HID_DRIVERS_PROBE,
                strerror(errno));
        return -1;
    }
    return 0;
}

/* A HID device needs the guard if it is on BUS_USB (prefix "0003:") or sits on a USB
 * interface (has bInterfaceClass), and is not an explicit boot keyboard (03:01:01).
 * Fails closed on USB HID devices if sysfs interface attributes cannot be read. */
static bool hid_needs_guard(const char *name)
{
    bool is_usb_bus = (strncmp(name, "0003:", 5) == 0);
    char p_cls[PATH_MAX], cls[16];
    snprintf(p_cls, sizeof(p_cls), HID_BUS_DIR "/devices/%s/../bInterfaceClass", name);
    bool has_usb_iface = (read_small_file(p_cls, cls, sizeof(cls)) == 0);
    if (!is_usb_bus && !has_usb_iface)
        return false;
    return !is_usb_boot_keyboard(name);
}

/* Verifies that `pin_path` references an active, live BPF struct_ops link rather than
 * a stale/dead pin file left behind after an earlier detach or HID ID reuse. */
static bool pin_is_live_struct_ops(const char *pin_path)
{
    int fd = bpf_obj_get(pin_path);
    if (fd < 0)
        return false;
    struct bpf_link_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);
    bool live = (bpf_obj_get_info_by_fd(fd, &info, &info_len) == 0 &&
                 info.type == BPF_LINK_TYPE_STRUCT_OPS &&
                 info.struct_ops.map_id != 0);
    close(fd);
    return live;
}

static int lock_run_dir(void)
{
    if (mkdir(RUN_DIR, 0700) != 0 && errno != EEXIST)
        return -1;
    int fd = open(LOCK_FILE, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    if (flock(fd, LOCK_EX) != 0) {
        close(fd);
        return -1;
    }
    return fd; /* released on close/exit */
}

/* Guard (if needed) and then bind one HID device. Fails closed: a device that needs
 * the guard but could not get it is left WITHOUT a driver (no input, no hidraw).
 *
 * When `fresh_device` is true (called from udev `probe` on a newly added device),
 * always replaces any stale pin at `hid_<id>` so HID ID reuse can never skip attach. */
static int probe_one(const char *name, const char *bpf_path, bool fresh_device)
{
    if (hid_needs_guard(name)) {
        int hid_id = 0;
        if (parse_hid_id(name, &hid_id) != 0)
            return -1;
        char pin_path[PATH_MAX];
        snprintf(pin_path, sizeof(pin_path), "%s/hid_%d", PIN_DIR, hid_id);
        bool already_live = (!fresh_device && hid_is_bound(name) && pin_is_live_struct_ops(pin_path));
        if (!already_live && attach_guard(hid_id, bpf_path) != 0) {
            fprintf(stderr,
                    "usbguard-hid-bpf: guard attach failed for %s; leaving it unbound (fail closed)\n",
                    name);
            return -1;
        }
    }
    return hid_bind(name);
}

static int cmd_probe(int argc, char **argv)
{
    if (argc < 1) {
        usage();
        return 1;
    }
    const char *name = argv[0];
    const char *bpf_path = DEFAULT_BPF_OBJ;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bpf") == 0 && i + 1 < argc) {
            bpf_path = argv[++i];
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 1;
        }
    }
    if (!valid_hid_dev_name(name)) {
        fprintf(stderr, "error: invalid HID device name '%s'\n", name);
        return 1;
    }
    int lock_fd = lock_run_dir();
    if (lock_fd < 0) {
        fprintf(stderr, "error: cannot lock %s: %s\n", LOCK_FILE, strerror(errno));
        return 1;
    }
    int rc = probe_one(name, bpf_path, true);
    close(lock_fd);
    return rc == 0 ? 0 : 1;
}

/* Returns true if the running kernel exposes HID-BPF struct_ops (`struct hid_bpf_ops`). */
static bool hid_bpf_supported(void)
{
    if (access(VMLINUX_BTF, R_OK) != 0)
        return false;
    struct btf *btf = btf__load_vmlinux_btf();
    if (libbpf_get_error(btf))
        return false;
    bool ok = btf__find_by_name_kind(btf, "hid_bpf_ops", BTF_KIND_STRUCT) > 0;
    btf__free(btf);
    return ok;
}

static int cmd_supported(void)
{
    if (hid_bpf_supported()) {
        printf("HID-BPF struct_ops supported\n");
        return 0;
    }
    fprintf(stderr, "HID-BPF struct_ops NOT supported by this kernel (need CONFIG_HID_BPF + BTF)\n");
    return 1;
}

/* Applies probe_one() (gate on) or a plain bind (gate off) to every HID device. */
static int for_each_hid_device(bool guard)
{
    DIR *dir = opendir(HID_BUS_DIR "/devices");
    if (!dir) {
        fprintf(stderr, "error: opendir(%s/devices): %s\n", HID_BUS_DIR, strerror(errno));
        return -1;
    }
    int failures = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (!valid_hid_dev_name(de->d_name))
            continue;
        int rc = guard ? probe_one(de->d_name, DEFAULT_BPF_OBJ, false) : hid_bind(de->d_name);
        if (rc != 0)
            failures++;
    }
    closedir(dir);
    return failures;
}

static int cmd_gate(int argc, char **argv)
{
    if (argc < 1 || (strcmp(argv[0], "on") != 0 && strcmp(argv[0], "off") != 0)) {
        usage();
        return 1;
    }
    bool on = strcmp(argv[0], "on") == 0;

    int lock_fd = lock_run_dir();
    if (lock_fd < 0) {
        fprintf(stderr, "error: cannot lock %s: %s\n", LOCK_FILE, strerror(errno));
        return 1;
    }

    if (on) {
        /* Refuse to gate a kernel that cannot attach guards: every new USB HID device
         * would stay unbound forever. */
        if (!hid_bpf_supported()) {
            fprintf(stderr, "error: refusing to enable the HID probe gate: HID-BPF unsupported\n");
            close(lock_fd);
            return 1;
        }
        /* Order matters: the flag (which activates the udev rule) is created BEFORE
         * autoprobe is disabled, so no device can be left unbound with no udev hook. */
        int ffd = open(GATE_FLAG, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (ffd < 0) {
            fprintf(stderr, "error: create %s: %s\n", GATE_FLAG, strerror(errno));
            close(lock_fd);
            return 1;
        }
        close(ffd);
        if (write_sysfs(HID_AUTOPROBE, "0") != 0) {
            fprintf(stderr, "error: write %s: %s\n", HID_AUTOPROBE, strerror(errno));
            (void)unlink(GATE_FLAG);
            close(lock_fd);
            return 1;
        }
        /* Guard devices that were already present (bound before the gate existed);
         * attaching triggers a kernel re-probe with the fixup applied. */
        int failures = for_each_hid_device(true);
        printf("HID probe gate enabled (%d device(s) failed and were left unbound)\n", failures);
    } else {
        if (write_sysfs(HID_AUTOPROBE, "1") != 0)
            fprintf(stderr, "warning: write %s: %s\n", HID_AUTOPROBE, strerror(errno));
        (void)unlink(GATE_FLAG);
        /* Re-bind anything the gate left unbound (attached guards stay pinned). */
        int failures = for_each_hid_device(false);
        printf("HID probe gate disabled (%d device(s) could not be bound)\n", failures);
    }
    close(lock_fd);
    return 0;
}

static int cmd_detach(int argc, char **argv)
{
    if (argc < 1) {
        usage();
        return 1;
    }
    int hid_id = 0;
    if (parse_hid_id(argv[0], &hid_id) != 0) {
        fprintf(stderr, "error: invalid HID device/id '%s'\n", argv[0]);
        return 1;
    }
    char pin_path[PATH_MAX];
    snprintf(pin_path, sizeof(pin_path), "%s/hid_%d", PIN_DIR, hid_id);
    if (unlink(pin_path) != 0) {
        if (errno == ENOENT) {
            printf("no guard pinned for hid_id=%d\n", hid_id);
            return 0;
        }
        fprintf(stderr, "error: unlink(%s) failed: %s\n", pin_path, strerror(errno));
        return 1;
    }
    printf("detached HID-BPF keyboard guard from hid_id=%d\n", hid_id);

    /* Unpinning makes the kernel re-probe the device asynchronously. When the probe
     * gate is on (drivers_autoprobe=0) or the re-probe races with something else,
     * make sure a named device does not end up without a driver. */
    if (valid_hid_dev_name(argv[0])) {
        char p[PATH_MAX];
        snprintf(p, sizeof(p), HID_BUS_DIR "/devices/%s", argv[0]);
        struct stat st;
        for (int i = 0; i < 20 && stat(p, &st) == 0 && !hid_is_bound(argv[0]); i++)
            usleep(100 * 1000);
        if (stat(p, &st) == 0 && !hid_is_bound(argv[0]))
            (void)hid_bind(argv[0]);
    }
    return 0;
}

static int cmd_status(void)
{
    bool btf_ok = (access(VMLINUX_BTF, R_OK) == 0);
    printf("kernel_btf: %s (%s)\n", btf_ok ? "available" : "missing", VMLINUX_BTF);
    printf("hid_bpf_struct_ops: %s\n", hid_bpf_supported() ? "supported" : "unsupported");
    char ap[8] = "?";
    (void)read_small_file(HID_AUTOPROBE, ap, sizeof(ap));
    printf("probe_gate: %s (drivers_autoprobe=%s)\n",
           access(GATE_FLAG, F_OK) == 0 ? "on" : "off", ap);
    printf("bpf_object: %s (%s)\n",
           access(DEFAULT_BPF_OBJ, R_OK) == 0 ? "installed" : "not found",
           DEFAULT_BPF_OBJ);

    DIR *dir = opendir(PIN_DIR);
    if (!dir) {
        printf("pinned_guards: none (%s not present)\n", PIN_DIR);
        return 0;
    }

    int count = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strncmp(de->d_name, "hid_", 4) == 0) {
            printf("  active: %s/%s\n", PIN_DIR, de->d_name);
            count++;
        }
    }
    closedir(dir);
    if (count == 0)
        printf("pinned_guards: none\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage();
        return 0;
    }
    if (strcmp(argv[1], "attach") == 0)
        return cmd_attach(argc - 2, argv + 2);
    if (strcmp(argv[1], "detach") == 0)
        return cmd_detach(argc - 2, argv + 2);
    if (strcmp(argv[1], "probe") == 0)
        return cmd_probe(argc - 2, argv + 2);
    if (strcmp(argv[1], "gate") == 0)
        return cmd_gate(argc - 2, argv + 2);
    if (strcmp(argv[1], "supported") == 0)
        return cmd_supported();
    if (strcmp(argv[1], "status") == 0)
        return cmd_status();

    fprintf(stderr, "error: unknown command '%s'\n", argv[1]);
    usage();
    return 1;
}
