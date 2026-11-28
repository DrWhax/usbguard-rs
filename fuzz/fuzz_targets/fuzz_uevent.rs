#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = usbguard_core::uevent::parse_netlink_uevent(data);
});
