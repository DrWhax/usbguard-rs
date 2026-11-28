#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(policy) = usbguard_core::config::parse_policy_toml(s) {
            let rendered = usbguard_core::config::render_policy_toml(&policy);
            let _ = usbguard_core::config::parse_policy_toml(&rendered);
        }
    }
});
