// SPDX-License-Identifier: GPL-2.0-or-later
//
// Linux 6.12+ / 7.x HID-BPF Report Descriptor Guard (`struct_ops/hid_rdesc_fixup`).
//
// Mitigates post-authorization HID Report Descriptor spoofing:
// when attached to an allowlisted non-keyboard HID device (such as a mouse `03:01:02`
// or generic HID device `03:00:00`), parses HID 1.11 report items before `hid-input`
// binds and rewrites any Global Usage Page = Keyboard/Keypad (0x07) item to
// Vendor-Defined (0xFF), preventing injected keystrokes.
//
// A special HID driver's `report_fixup` runs AFTER this BPF fixup and can put a keyboard
// back (hid-keytouch replaces the whole descriptor), so usbguard-hid-bpf only lets a
// guarded device bind to hid-generic or an admin-allowlisted driver.
//
// Deliberately NO `hid_device_event` program: registering one on a HID device that has
// not been parsed yet (the probe gate's normal case) makes the kernel size its event
// buffer from zero reports (kzalloc(0) == ZERO_SIZE_PTR) and never resize it, and the
// first input report then oopses in dispatch_hid_bpf_device_event(). Seen on 7.3.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define HID_MAX_DESCRIPTOR_SIZE 4096
#define HID_MAX_ITEMS           512

#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

struct list_head {
    struct list_head *next;
    struct list_head *prev;
};

struct hid_device;

enum hid_report_type {
    HID_INPUT_REPORT   = 0,
    HID_OUTPUT_REPORT  = 1,
    HID_FEATURE_REPORT = 2,
};

enum hid_class_request {
    HID_REQ_GET_REPORT   = 0x01,
    HID_REQ_GET_IDLE     = 0x02,
    HID_REQ_GET_PROTOCOL = 0x03,
    HID_REQ_SET_REPORT   = 0x09,
    HID_REQ_SET_IDLE     = 0x0a,
    HID_REQ_SET_PROTOCOL = 0x0b,
};

struct hid_bpf_ctx {
    struct hid_device *hid;
    __u32 allocated_size;
    union {
        __s32 retval;
        __s32 size;
    };
} __attribute__((preserve_access_index));

struct hid_bpf_ops {
    int hid_id;
    __u32 flags;
    struct list_head list;
    int (*hid_device_event)(struct hid_bpf_ctx *ctx, enum hid_report_type report_type,
                            __u64 source);
    int (*hid_rdesc_fixup)(struct hid_bpf_ctx *ctx);
    int (*hid_hw_request)(struct hid_bpf_ctx *ctx, unsigned char reportnum,
                          enum hid_report_type rtype, enum hid_class_request reqtype,
                          __u64 source);
    int (*hid_hw_output_report)(struct hid_bpf_ctx *ctx, __u64 source);
    struct hid_device *hdev;
};

extern __u8 *hid_bpf_get_data(struct hid_bpf_ctx *ctx, unsigned int offset,
                              const unsigned long sz) __ksym;

/* Verifier-friendly descriptor accessors: the explicit range check plus the
 * power-of-two mask let the verifier prove every access stays inside the
 * HID_MAX_DESCRIPTOR_SIZE buffer returned by hid_bpf_get_data(). */
/* `barrier_var()` stops clang from folding several accesses into one shared
 * `data + pos` pointer with constant offsets (e.g. `*(r8 + 1)`): the verifier cannot
 * relate such a pointer to a later bounds check and rejects the program. */
static __always_inline __u8 rd8(const __u8 *data, __u32 off)
{
    if (off >= HID_MAX_DESCRIPTOR_SIZE)
        return 0;
    __u32 idx = off;
    barrier_var(idx);
    idx &= HID_MAX_DESCRIPTOR_SIZE - 1;
    return data[idx];
}

static __always_inline void wr8(__u8 *data, __u32 off, __u8 v)
{
    if (off >= HID_MAX_DESCRIPTOR_SIZE)
        return;
    __u32 idx = off;
    barrier_var(idx);
    idx &= HID_MAX_DESCRIPTOR_SIZE - 1;
    data[idx] = v;
}

struct scan_ctx {
    __u8 *data;
    __u32 len;
    __u32 pos;
};

/* One HID item per call. Driven by bpf_loop() so the verifier checks this body once
 * instead of unrolling HID_MAX_ITEMS iterations (which exceeds its complexity limit).
 *
 * Keyboard/Keypad usages can be declared in two ways, and both are neutralized:
 *   1. Global Usage Page (1, 2 or 4 byte payload) == 0x0007  -> 0x00FF
 *   2. Extended (4-byte) Local Usage / Usage Minimum / Usage Maximum whose high
 *      16 bits carry the page (0x0007xxxx)              -> 0x00FFxxxx
 *      (the kernel honors the embedded page even with no Usage Page item at all) */
static long scan_item(__u64 index, void *arg)
{
    struct scan_ctx *c = arg;
    __u8 *data = c->data;
    __u32 len = c->len;
    __u32 pos = c->pos;

    if (pos >= len)
        return 1; /* done */

    __u8 header = rd8(data, pos);

    // Long item: <tag 0xF?> <data_len> <long_item_tag> <payload...>
    // The kernel's fetch_item() treats ANY header whose tag nibble is 0xF as a long
    // item (not just 0xFE), so mirror that to keep both parsers in step.
    if ((header >> 4) == 0xF) {
        if (pos + 2 >= len) {
            c->pos = len;
            return 1;
        }
        c->pos = pos + 3 + (__u32)rd8(data, pos + 1);
        return 0;
    }

    __u8 size_code = header & 0x03;
    __u32 payload_len = (size_code == 3) ? 4 : size_code;
    __u8 tag_type = header & 0xFC;

    if (pos + payload_len >= len) {
        // Truncated final item: nothing more for the kernel to parse either.
        c->pos = len;
        return 1;
    }

    if (tag_type == 0x04) {
        // Global Usage Page (tag 0, type Global).
        // Note: Linux hid-core computes `(global.usage_page << 16) | usage` in 32-bit
        // arithmetic, discarding the upper 16 bits of a 4-byte Usage Page. Therefore
        // BOTH 2-byte (`0x0007`) and 4-byte (`0xXXXX0007`) payloads with low 16 bits
        // equal to `0x0007` select Keyboard/Keypad and must be neutralized.
        if (payload_len == 1) {
            if (rd8(data, pos + 1) == 0x07)
                wr8(data, pos + 1, 0xFF);
        } else if (payload_len == 2 || payload_len == 4) {
            if (rd8(data, pos + 1) == 0x07 && rd8(data, pos + 2) == 0x00)
                wr8(data, pos + 1, 0xFF);
        }
    } else if ((tag_type == 0x08 || tag_type == 0x18 || tag_type == 0x28) && payload_len == 4) {
        // Local Usage (0x08), Usage Minimum (0x18), Usage Maximum (0x28) with a
        // 32-bit extended usage: bytes 3..4 (little endian) are the usage page.
        if (rd8(data, pos + 3) == 0x07 && rd8(data, pos + 4) == 0x00)
            wr8(data, pos + 3, 0xFF);
    }

    c->pos = pos + 1 + payload_len;
    return 0;
}

SEC("struct_ops/hid_rdesc_fixup")
int BPF_PROG(usbguard_rdesc_fixup, struct hid_bpf_ctx *hctx)
{
    __s32 raw_size = hctx->size;
    if (raw_size <= 0)
        return 0;

    __u32 len = (__u32)raw_size;
    __u8 *data = hid_bpf_get_data(hctx, 0, HID_MAX_DESCRIPTOR_SIZE);
    if (!data)
        return 0; /* cannot happen: rdesc_fixup always gets a HID_MAX_DESCRIPTOR_SIZE buffer */

    if (len > HID_MAX_DESCRIPTOR_SIZE) {
        wr8(data, 0, 0x06);
        wr8(data, 1, 0x00);
        wr8(data, 2, 0xFF);
        wr8(data, 3, 0x09);
        wr8(data, 4, 0x01);
        wr8(data, 5, 0xA1);
        wr8(data, 6, 0x01);
        wr8(data, 7, 0xC0);
        return 8;
    }

    struct scan_ctx c = { .data = data, .len = len, .pos = 0 };
    long n = bpf_loop(HID_MAX_ITEMS, scan_item, &c, 0);

    // Fail closed: if the descriptor has more items than we inspected (or bpf_loop
    // failed), replace it with an inert vendor-defined descriptor so a keyboard
    // collection cannot be hidden past the scan limit:
    // Usage Page (Vendor 0xFF00), Usage (1), Collection (Application), End Collection.
    if (n < 0 || c.pos < len) {
        wr8(data, 0, 0x06);
        wr8(data, 1, 0x00);
        wr8(data, 2, 0xFF);
        wr8(data, 3, 0x09);
        wr8(data, 4, 0x01);
        wr8(data, 5, 0xA1);
        wr8(data, 6, 0x01);
        wr8(data, 7, 0xC0);
        return 8;
    }

    return 0;
}

SEC(".struct_ops.link")
struct hid_bpf_ops usbguard_keyboard_guard = {
    .hid_rdesc_fixup = (void *)usbguard_rdesc_fixup,
};

char _license[] SEC("license") = "GPL";
