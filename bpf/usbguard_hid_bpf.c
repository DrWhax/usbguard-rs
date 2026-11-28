// SPDX-License-Identifier: GPL-2.0-or-later
//
// Standalone HID-BPF loader for usbguard-rs (`usbguard-hid-bpf`).
// Kept separate from `usbguard-daemon` so the core daemon needs zero CAP_BPF.

#define _POSIX_C_SOURCE 200809L

#include <bpf/libbpf.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEFAULT_BPF_OBJ "/usr/lib/usbguard-rs/hid_keyboard_guard.bpf.o"
#define PIN_DIR         "/sys/fs/bpf/usbguard-rs"
#define VMLINUX_BTF     "/sys/kernel/btf/vmlinux"

static void usage(void)
{
    printf("usbguard-hid-bpf <COMMAND> [OPTIONS]\n\n"
           "Commands:\n"
           "  attach <hid_dev|id> [--bpf <obj>] [--force]  Attach keyboard guard to a HID device\n"
           "  detach <hid_dev|id>                          Detach and unpin guard for a HID device\n"
           "  status                                       Show BTF readiness and pinned guards\n");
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

/* Safety check: returns true if the HID device's parent USB interface is an explicit
 * boot keyboard (03:01:01) so automatic udev rules never block a real keyboard. */
static bool is_usb_boot_keyboard(const char *hid_dev_name)
{
    if (!hid_dev_name || !strchr(hid_dev_name, ':'))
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

    if (access(VMLINUX_BTF, R_OK) != 0) {
        fprintf(stderr,
                "error: %s not found; kernel must be built with CONFIG_DEBUG_INFO_BTF=y and CONFIG_HID_BPF=y\n",
                VMLINUX_BTF);
        return 1;
    }

    if (ensure_pin_dir() != 0)
        return 1;

    char pin_path[PATH_MAX];
    snprintf(pin_path, sizeof(pin_path), "%s/hid_%d", PIN_DIR, hid_id);

    /* Remove any stale pin before attaching fresh link. */
    (void)unlink(pin_path);

    struct bpf_object *obj = bpf_object__open_file(bpf_path, NULL);
    int err = libbpf_get_error(obj);
    if (err) {
        fprintf(stderr, "error: failed to open %s: %s\n", bpf_path, strerror(-err));
        return 1;
    }

    struct bpf_map *ops_map = bpf_object__find_map_by_name(obj, "usbguard_keyboard_guard");
    if (!ops_map) {
        fprintf(stderr, "error: struct_ops map 'usbguard_keyboard_guard' not found in %s\n", bpf_path);
        bpf_object__close(obj);
        return 1;
    }

    size_t val_sz = 0;
    void *init_val = bpf_map__initial_value(ops_map, &val_sz);
    if (!init_val || val_sz < sizeof(int)) {
        fprintf(stderr, "error: unable to access struct_ops initial value\n");
        bpf_object__close(obj);
        return 1;
    }

    /* Per linux/hid_bpf.h, `int hid_id` is guaranteed to be the first field of `struct hid_bpf_ops`. */
    memcpy(init_val, &hid_id, sizeof(int));

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "error: bpf_object__load failed: %s\n", strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    struct bpf_link *link = bpf_map__attach_struct_ops(ops_map);
    err = libbpf_get_error(link);
    if (err) {
        fprintf(stderr, "error: attach_struct_ops(hid_id=%d) failed: %s\n", hid_id, strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    err = bpf_link__pin(link, pin_path);
    if (err) {
        fprintf(stderr, "error: bpf_link__pin(%s) failed: %s\n", pin_path, strerror(-err));
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }

    printf("attached HID-BPF keyboard guard to hid_id=%d (pinned at %s)\n", hid_id, pin_path);
    bpf_link__destroy(link);
    bpf_object__close(obj);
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
    return 0;
}

static int cmd_status(void)
{
    bool btf_ok = (access(VMLINUX_BTF, R_OK) == 0);
    printf("kernel_btf: %s (%s)\n", btf_ok ? "available" : "missing", VMLINUX_BTF);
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
    if (strcmp(argv[1], "status") == 0)
        return cmd_status();

    fprintf(stderr, "error: unknown command '%s'\n", argv[1]);
    usage();
    return 1;
}
