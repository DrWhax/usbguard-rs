//! Pure-Rust FIPS 180-4 SHA-256 and domain-separated, length-prefixed device fingerprinting.
//!
//! Eliminates C crypto FFI, shallow-copy double-frees, and unframed concatenation.

use std::fmt;

use crate::usb::UsbDeviceId;

const DEVICE_HASH_DOMAIN: &[u8] = b"usbguard-rs:device:v1";
const PARENT_PATH_DOMAIN: &[u8] = b"usbguard-rs:parent-path:v1";
const THUNDERBOLT_DEVICE_DOMAIN: &[u8] = b"usbguard-rs:thunderbolt-device:v1";

/// Strongly-typed SHA-256 digest (`sha256:<64-hex>`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceHash([u8; 32]);

impl DeviceHash {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            use fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Parses `"sha256:<64 hex chars>"` (or raw 64 hex chars).
    pub fn parse(input: &str) -> Result<Self, HashParseError> {
        let hex = input.strip_prefix("sha256:").unwrap_or(input);
        if hex.len() != 64 {
            return Err(HashParseError::InvalidLength);
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let start = i.checked_mul(2).ok_or(HashParseError::InvalidHex)?;
            let end = start.checked_add(2).ok_or(HashParseError::InvalidHex)?;
            let pair = hex.get(start..end).ok_or(HashParseError::InvalidHex)?;
            *slot = u8::from_str_radix(pair, 16).map_err(|_| HashParseError::InvalidHex)?;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for DeviceHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.to_hex())
    }
}

impl fmt::Debug for DeviceHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceHash({self})")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashParseError {
    InvalidLength,
    InvalidHex,
}

impl fmt::Display for HashParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HashParseError {}

/// Computes a domain-separated, length-prefixed v1 SHA-256 fingerprint for a USB device.
///
/// For Linux root-hub controllers (`is_controller == true` with vendor `0x1d6b` and
/// product `0x0001..=0x0003`), `bcdDevice` bytes 12..14 of the 18-byte device descriptor
/// are zeroed so kernel upgrades do not invalidate controller hashes—and unlike C++
/// USBGuard, this normalization is restricted strictly to verified controllers.
#[must_use]
pub fn compute_device_hash(
    name: &str,
    device_id: UsbDeviceId,
    serial: &str,
    raw_descriptors: &[u8],
    is_controller: bool,
) -> DeviceHash {
    let mut h = Sha256::new();
    h.update_len_prefixed(DEVICE_HASH_DOMAIN);
    h.update_len_prefixed(name.as_bytes());
    h.update(&device_id.vendor.to_le_bytes());
    h.update(&device_id.product.to_le_bytes());
    h.update_len_prefixed(serial.as_bytes());

    let normalize_root_hub = is_controller
        && device_id.vendor == 0x1d6b
        && matches!(device_id.product, 0x0001..=0x0003)
        && raw_descriptors.len() >= 18;

    if normalize_root_hub {
        let mut normalized = raw_descriptors.to_vec();
        if let Some(b12) = normalized.get_mut(12) {
            *b12 = 0;
        }
        if let Some(b13) = normalized.get_mut(13) {
            *b13 = 0;
        }
        h.update_len_prefixed(&normalized);
    } else {
        h.update_len_prefixed(raw_descriptors);
    }

    DeviceHash(h.finalize())
}

/// Computes a domain-separated parent hash for root controllers (whose parent is a PCI/SoC path).
#[must_use]
pub fn compute_parent_path_hash(parent_sysfs_path: &str) -> DeviceHash {
    let mut h = Sha256::new();
    h.update_len_prefixed(PARENT_PATH_DOMAIN);
    h.update_len_prefixed(parent_sysfs_path.as_bytes());
    DeviceHash(h.finalize())
}

/// Computes a domain-separated, length-prefixed fingerprint for a Thunderbolt device.
///
/// The separate domain prefix means a Thunderbolt hash can never equal a USB device
/// hash. Missing IDs (the kernel hides `vendor`/`device` when they are zero) are
/// encoded distinctly from an ID of `0`. Route, domain and authorization state are
/// not part of the identity.
#[must_use]
pub fn compute_thunderbolt_hash(
    vendor: Option<u16>,
    device: Option<u16>,
    vendor_name: &str,
    device_name: &str,
    unique_id: &str,
) -> DeviceHash {
    let mut h = Sha256::new();
    h.update_len_prefixed(THUNDERBOLT_DEVICE_DOMAIN);
    for id in [vendor, device] {
        match id {
            Some(v) => {
                h.update(&[1]);
                h.update(&v.to_le_bytes());
            }
            None => h.update(&[0]),
        }
    }
    h.update_len_prefixed(vendor_name.as_bytes());
    h.update_len_prefixed(device_name.as_bytes());
    h.update_len_prefixed(unique_id.as_bytes());
    DeviceHash(h.finalize())
}

/// Minimal, panic-free FIPS 180-4 SHA-256 implementation (can be swapped for `sha2` crate).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update_len_prefixed(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.update(&len.to_le_bytes());
        self.update(bytes);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64usize.saturating_sub(self.buf_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len.saturating_add(take)),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len = self.buf_len.saturating_add(take);
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            self.compress(block);
        }

        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.buf_len = rem.len();
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let zeros = [0u8; 64];
        if self.buf_len > 56 {
            let pad = 64usize.saturating_sub(self.buf_len);
            if let Some(slice) = zeros.get(..pad) {
                self.update(slice);
            }
        }
        let pad = 56usize.saturating_sub(self.buf_len);
        if let Some(slice) = zeros.get(..pad) {
            self.update(slice);
        }
        self.update(&bit_len.to_be_bytes());

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            let start = i.saturating_mul(4);
            if let Some(dst) = out.get_mut(start..start.saturating_add(4)) {
                dst.copy_from_slice(&word.to_be_bytes());
            }
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0usize..16 {
            let j = i.saturating_mul(4);
            let bytes = [
                *block.get(j).unwrap_or(&0),
                *block.get(j.saturating_add(1)).unwrap_or(&0),
                *block.get(j.saturating_add(2)).unwrap_or(&0),
                *block.get(j.saturating_add(3)).unwrap_or(&0),
            ];
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes(bytes);
            }
        }
        for i in 16usize..64 {
            let w15 = *w.get(i.saturating_sub(15)).unwrap_or(&0);
            let w2 = *w.get(i.saturating_sub(2)).unwrap_or(&0);
            let w16 = *w.get(i.saturating_sub(16)).unwrap_or(&0);
            let w7 = *w.get(i.saturating_sub(7)).unwrap_or(&0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16
                    .wrapping_add(s0)
                    .wrapping_add(w7)
                    .wrapping_add(s1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0usize..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*K.get(i).unwrap_or(&0))
                .wrapping_add(*w.get(i).unwrap_or(&0));
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let deltas = [a, b, c, d, e, f, g, h];
        for (st, delta) in self.state.iter_mut().zip(deltas) {
            *st = st.wrapping_add(delta);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        let digest = DeviceHash(h.finalize());
        assert_eq!(
            digest.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn length_prefixed_device_hash_prevents_boundary_shifts() {
        let id = UsbDeviceId::new(0x1234, 0x5678);
        let h1 = compute_device_hash("ab", id, "cd", b"\x12\x01", false);
        let h2 = compute_device_hash("a", id, "bcd", b"\x12\x01", false);
        assert_ne!(h1, h2);
    }
}
