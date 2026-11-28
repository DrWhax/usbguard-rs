#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = usbguard_core::hid::inspect_report_descriptor(data);
});
