#!/usr/bin/env python3
"""Runtime test for the HID-BPF keyboard guard, using virtual devices from /dev/uhid.

Run as root on a machine where usbguard-hid-bpf-gate.service is active. The udev rule
then runs `usbguard-hid-bpf probe` on each virtual device, exactly as for real hardware.

Tests:
  1. Mouse with a hidden keyboard collection, on the USB bus, bound to hid-generic:
     the guard is attached, mouse input arrives, and no input node can report KEY_A.
  2. Probing the same device again (like `udevadm trigger --action=add`) reuses the
     live guard: the pinned link ID does not change and the device stays bound.
  3. Device that a special driver (hid-multitouch) would claim: the loader refuses it
     BEFORE attaching (attaching would reprobe and bind that driver), so it stays
     unbound with no guard and no input nodes.
"""

import glob
import os
import select
import struct
import subprocess
import sys
import time

UHID_DESTROY = 1
UHID_CREATE2 = 11
UHID_INPUT2 = 12
BUS_USB = 0x03
EVENT_SIZE = 4 + 128 + 64 + 64 + 2 + 2 + 4 + 4 + 4 + 4 + 4096  # packed struct uhid_event
PIN_DIR = "/sys/fs/bpf/usbguard-rs"
EV_KEY, EV_REL = 0x01, 0x02
KEY_A = 30
INPUT_EVENT = struct.Struct("llHHi")  # struct input_event on 64-bit

# Hidden keyboard application collection (report 2): modifiers, reserved, 6 key slots.
HIDDEN_KEYBOARD = [
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x02,
    0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x95, 0x01, 0x75, 0x08, 0x81, 0x03,
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00,
    0xC0,
]

# Mouse (report 1: buttons, dx, dy) + the hidden keyboard.
MOUSE_WITH_HIDDEN_KEYBOARD = bytes([
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01,
    0x09, 0x01, 0xA1, 0x00,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02,
    0x95, 0x01, 0x75, 0x05, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
    0xC0, 0xC0,
] + HIDDEN_KEYBOARD)

# Touch screen with a Contact Identifier usage: hid_scan_report() puts the device in
# HID_GROUP_MULTITOUCH, so hid-multitouch claims it instead of hid-generic. No feature
# reports, so the driver sends no GET_REPORT requests to the (silent) uhid device.
MULTITOUCH_WITH_HIDDEN_KEYBOARD = bytes([
    0x05, 0x0D, 0x09, 0x04, 0xA1, 0x01, 0x85, 0x03,
    0x09, 0x22, 0xA1, 0x02,
    0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,   # tip switch
    0x95, 0x07, 0x81, 0x03,                                                   # padding
    0x09, 0x51, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,               # contact id
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xFF, 0x0F, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
    0xC0,
    0x05, 0x0D, 0x09, 0x54, 0x25, 0x0A, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,   # contact count
    0xC0,
] + HIDDEN_KEYBOARD)

failures = 0


def check(cond, msg):
    global failures
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        failures += 1


def uhid_create(fd, name, vendor, product, rdesc):
    ev = struct.pack(
        "<I128s64s64sHHIIII4096s",
        UHID_CREATE2, name.encode(), b"usbguard-test", b"", len(rdesc), BUS_USB,
        vendor, product, 0, 0, rdesc,
    )
    assert len(ev) == EVENT_SIZE
    os.write(fd, ev)


def uhid_input(fd, data):
    ev = struct.pack("<IH4096s", UHID_INPUT2, len(data), data)
    os.write(fd, ev.ljust(EVENT_SIZE, b"\0"))


def uhid_destroy(fd):
    os.write(fd, struct.pack("<I", UHID_DESTROY).ljust(EVENT_SIZE, b"\0"))


def find_hid(vendor, product, timeout=10.0):
    """Waits for the HID device to appear and for udev's probe to finish."""
    pat = f"/sys/bus/hid/devices/0003:{vendor:04X}:{product:04X}.*"
    deadline = time.time() + timeout
    while time.time() < deadline:
        devs = glob.glob(pat)
        if devs:
            subprocess.run(["udevadm", "settle", "-t", "10"], check=False)
            time.sleep(0.5)
            return os.path.basename(sorted(devs)[-1])
        time.sleep(0.1)
    return None


def hid_id(name):
    return int(name.rsplit(".", 1)[1], 16)


def driver_of(name):
    link = f"/sys/bus/hid/devices/{name}/driver"
    return os.path.basename(os.readlink(link)) if os.path.islink(link) else None


def pinned_link_id(hid):
    out = subprocess.run(
        ["bpftool", "link", "show", "pinned", f"{PIN_DIR}/hid_{hid}"],
        capture_output=True, text=True, check=False,
    ).stdout
    return out.split(":", 1)[0].strip() if out else None


def status_line(hid):
    out = subprocess.run(["usbguard-hid-bpf", "status"], capture_output=True, text=True).stdout
    return next((l.strip() for l in out.splitlines() if f"/hid_{hid} " in l or l.endswith(f"/hid_{hid}")), "")


def event_nodes(name):
    return sorted(glob.glob(f"/sys/bus/hid/devices/{name}/input/input*/event*"))


def has_key(event_sysdir, code):
    caps = open(os.path.join(os.path.dirname(event_sysdir), "capabilities/key")).read().split()
    bits = 0
    for word in caps:  # most significant word first
        bits = (bits << 64) | int(word, 16)
    return bool(bits >> code & 1)


def inject_and_read(paths, uhid_fd, reports, seconds=0.5):
    """Opens the evdev nodes FIRST (events are only delivered to open clients), then
    injects `reports` through uhid and collects what arrives."""
    fds = [os.open(f"/dev/input/{os.path.basename(p)}", os.O_RDONLY | os.O_NONBLOCK) for p in paths]
    got = []
    try:
        time.sleep(0.2)  # let hid-input finish opening the device (hid_hw_open)
        for r in reports:
            uhid_input(uhid_fd, r)
        deadline = time.time() + seconds
        while time.time() < deadline:
            r, _, _ = select.select(fds, [], [], max(0.0, deadline - time.time()))
            for fd in r:
                data = os.read(fd, INPUT_EVENT.size * 64)
                for i in range(0, len(data) - INPUT_EVENT.size + 1, INPUT_EVENT.size):
                    _, _, typ, code, val = INPUT_EVENT.unpack_from(data, i)
                    got.append((typ, code, val))
    finally:
        for fd in fds:
            os.close(fd)
    return got


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    if not os.path.exists("/run/usbguard-hid-bpf/gate"):
        sys.exit("HID probe gate is not active (systemctl start usbguard-hid-bpf-gate)")

    fd = os.open("/dev/uhid", os.O_RDWR | os.O_CLOEXEC)

    print("[1] mouse + hidden keyboard on BUS_USB -> guarded, bound to hid-generic")
    uhid_create(fd, "usbguard-test mouse", 0x1209, 0xA001, MOUSE_WITH_HIDDEN_KEYBOARD)
    name = find_hid(0x1209, 0xA001)
    check(name is not None, f"HID device created ({name})")
    if name:
        hid = hid_id(name)
        check(os.path.exists(f"{PIN_DIR}/hid_{hid}"), "guard link pinned")
        check(driver_of(name) == "hid-generic", f"bound to hid-generic (got {driver_of(name)})")
        check(status_line(hid) != "", f"status lists the guard: {status_line(hid)!r}")
        nodes = event_nodes(name)
        check(len(nodes) > 0, f"input node(s) created: {[os.path.basename(n) for n in nodes]}")
        check(not any(has_key(n, KEY_A) for n in nodes), "no input node can report KEY_A")

        evs = inject_and_read(nodes, fd, [
            bytes([2, 0, 0, 0x04, 0, 0, 0, 0, 0]),  # keyboard report: 'a' down
            bytes([2, 0, 0, 0, 0, 0, 0, 0, 0]),     # all keys up
            bytes([1, 0, 5, 3]),                    # mouse report: dx=5, dy=3
        ])
        check(not any(t == EV_KEY and c == KEY_A for t, c, _ in evs), "injected 'a' produced no KEY_A event")
        check(any(t == EV_REL for t, _, _ in evs), "mouse movement delivered")

        print("[2] probe again (synthetic add) -> live guard reused, not replaced")
        before = pinned_link_id(hid)
        subprocess.run(["udevadm", "trigger", "--action=add", f"/sys/bus/hid/devices/{name}"], check=False)
        subprocess.run(["udevadm", "settle", "-t", "10"], check=False)
        r = subprocess.run(["usbguard-hid-bpf", "probe", name], capture_output=True, text=True)
        after = pinned_link_id(hid)
        check(before is not None and before == after, f"pinned link id unchanged ({before} -> {after})")
        check("already attached" in r.stdout, "loader reported 'already attached'")
        check(driver_of(name) == "hid-generic", "still bound to hid-generic")
        nodes = event_nodes(name)
        evs = inject_and_read(nodes, fd, [bytes([1, 0, 5, 3])])
        check(any(t == EV_REL for t, _, _ in evs), "mouse movement still delivered")

    uhid_destroy(fd)
    os.close(fd)
    time.sleep(1)
    if name:
        subprocess.run(["udevadm", "settle", "-t", "10"], check=False)
        check(not os.path.exists(f"{PIN_DIR}/hid_{hid_id(name)}"), "guard unpinned after device removal")

    print("[3] device hid-multitouch would claim -> refused before attach, unbound")
    fd = os.open("/dev/uhid", os.O_RDWR | os.O_CLOEXEC)
    uhid_create(fd, "usbguard-test touch", 0x1209, 0xA002, MULTITOUCH_WITH_HIDDEN_KEYBOARD)
    name = find_hid(0x1209, 0xA002)
    check(name is not None, f"HID device created ({name})")
    if name:
        hid = hid_id(name)
        check(not os.path.exists(f"{PIN_DIR}/hid_{hid}"), "no guard attached (refused first)")
        check(driver_of(name) is None, f"left unbound (driver: {driver_of(name)})")
        check(not event_nodes(name), "no input nodes")
        uhid_input(fd, bytes([3, 1, 1, 0x10, 0, 0x10, 0, 1]))  # touch report: harmless, unbound
        check(True, "input report to the unbound device did not crash")
    uhid_destroy(fd)
    os.close(fd)
    time.sleep(1)
    subprocess.run(["udevadm", "settle", "-t", "10"], check=False)

    print(f"\n{'ALL PASSED' if failures == 0 else f'{failures} FAILURE(S)'}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
