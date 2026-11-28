// SPDX-License-Identifier: GPL-2.0-or-later
//
// Linux 6.12+ / 7.x HID-BPF Report Descriptor Guard (`struct_ops/hid_rdesc_fixup`).
//
// Mitigates post-authorization HID Report Descriptor spoofing:
// when attached to an allowlisted non-keyboard HID device (such as a mouse `03:01:02`
// or generic HID device `03:00:00`), parses HID 1.11 report items before `hid-input`
// binds and rewrites any Global Usage Page = Keyboard/Keypad (0x07) item to
// Vendor-Defined (0xFF), preventing injected keystrokes.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define HID_MAX_DESCRIPTOR_SIZE 4096
#define HID_MAX_ITEMS           512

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

SEC("struct_ops/hid_rdesc_fixup")
int BPF_PROG(usbguard_rdesc_fixup, struct hid_bpf_ctx *hctx)
{
    __s32 raw_size = hctx->size;
    if (raw_size <= 0)
        return 0;

    __u32 len = (__u32)raw_size;
    if (len > HID_MAX_DESCRIPTOR_SIZE)
        len = HID_MAX_DESCRIPTOR_SIZE;

    __u8 *data = hid_bpf_get_data(hctx, 0, HID_MAX_DESCRIPTOR_SIZE);
    if (!data)
        return 0;

    // Bounded HID 1.11 item-by-item scan: rewrites only Global Usage Page items
    // selecting Keyboard/Keypad (0x0007) to Vendor-Defined (0x00FF).
    __u32 pos = 0;
    for (__u32 step = 0; step < HID_MAX_ITEMS; step++) {
        if (pos >= len || pos >= HID_MAX_DESCRIPTOR_SIZE)
            break;

        __u8 header = data[pos];

        // Long item: 0xFE <data_len> <long_item_tag> <payload...>
        if (header == 0xFE) {
            if (pos + 2 >= len || pos + 2 >= HID_MAX_DESCRIPTOR_SIZE)
                break;
            __u32 lsize = data[pos + 1];
            pos += 3 + lsize;
            continue;
        }

        __u8 size_code = header & 0x03;
        __u32 payload_len = (size_code == 3) ? 4 : size_code;

        // Global Usage Page: tag=0x0, type=Global(0x1) -> (header & 0xFC) == 0x04
        if ((header & 0xFC) == 0x04) {
            if (payload_len == 1 && pos + 1 < len && pos + 1 < HID_MAX_DESCRIPTOR_SIZE) {
                if (data[pos + 1] == 0x07)
                    data[pos + 1] = 0xFF;
            } else if (payload_len == 2 && pos + 2 < len && pos + 2 < HID_MAX_DESCRIPTOR_SIZE) {
                if (data[pos + 1] == 0x07 && data[pos + 2] == 0x00)
                    data[pos + 1] = 0xFF;
            }
        }

        pos += 1 + payload_len;
    }

    return 0;
}

SEC(".struct_ops.link")
struct hid_bpf_ops usbguard_keyboard_guard = {
    .hid_rdesc_fixup = (void *)usbguard_rdesc_fixup,
};

char _license[] SEC("license") = "GPL";
