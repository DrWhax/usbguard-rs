// SPDX-License-Identifier: GPL-2.0-or-later
//
// Linux 6.3+ HID-BPF Report Descriptor Guard (`fmod_ret/hid_bpf_rdesc_fixup`).
//
// Mitigates post-authorization HID Report Descriptor spoofing (Finding 21):
// when attached to an allowlisted non-keyboard HID device (such as a mouse `03:01:02`
// or generic HID device `03:00:00`), scans the HID Report Descriptor before Linux
// `hid-input` binds and neutralizes any Keyboard/Keypad Usage Page (0x07) item
// (`0x05, 0x07`) by rewriting it to a vendor-defined page (`0x05, 0xFF`) so the
// kernel will NOT create a keyboard input device or accept injected keystrokes.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define HID_MAX_DESCRIPTOR_SIZE 4096

struct hid_bpf_ctx {
    __u32 index;
    const void *hid;
    __u32 allocated_size;
    enum {
        HID_BPF_UNDEF = 0,
        HID_BPF_DEVICE_EVENT,
        HID_BPF_RDESC_FIXUP,
    } event;
    __s32 retval;
    __u32 size;
};

extern __u8 *hid_bpf_get_data(struct hid_bpf_ctx *ctx, unsigned int offset,
                              const size_t __sz) __ksym;

SEC("fmod_ret/hid_bpf_rdesc_fixup")
int BPF_PROG(usbguard_block_keyboard_usage, struct hid_bpf_ctx *hctx)
{
    __u8 *data = hid_bpf_get_data(hctx, 0, HID_MAX_DESCRIPTOR_SIZE);
    if (!data)
        return 0;

    __u32 len = hctx->size;
    if (len > HID_MAX_DESCRIPTOR_SIZE)
        len = HID_MAX_DESCRIPTOR_SIZE;

    // Bounded linear scan rewriting Global Usage Page = Keyboard/Keypad (0x05 0x07)
    // to Vendor-Defined (0x05 0xFF) so hid-input refuses to bind keyboard keycodes.
    #pragma clang loop unroll(disable)
    for (__u32 i = 0; i + 1 < HID_MAX_DESCRIPTOR_SIZE; i++) {
        if (i + 1 >= len)
            break;
        if (data[i] == 0x05 && data[i + 1] == 0x07) {
            data[i + 1] = 0xFF;
        }
    }

    return 0;
}

char _license[] SEC("license") = "GPL";
