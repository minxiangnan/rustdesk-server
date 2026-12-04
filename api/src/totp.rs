const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn random_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    base32_encode(&bytes)
}

pub fn at(secret_b32: &str, unix: i64) -> Option<String> {
    let secret = base32_decode(secret_b32).ok()?;
    let counter = unix.div_euclid(30);
    if counter < 0 {
        return None;
    }
    Some(format!("{:06}", hotp(&secret, counter as u64)))
}

pub fn matches(secret_b32: &str, code: &str, unix: i64) -> bool {
    matched_step(secret_b32, code, unix).is_some()
}

/// The 30-second step a code matches, preferring the newest step in the window.
pub fn matched_step(secret_b32: &str, code: &str, unix: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let Ok(code) = code.parse::<u32>() else {
        return None;
    };
    let Ok(secret) = base32_decode(secret_b32) else {
        return None;
    };
    let step = unix.div_euclid(30);
    for delta in [1_i64, 0, -1] {
        let counter = step + delta;
        if counter >= 0 && hotp(&secret, counter as u64) == code {
            return Some(counter);
        }
    }
    None
}

fn hotp(secret: &[u8], counter: u64) -> u32 {
    use hmac::Mac;
    let Ok(mut mac) = hmac::Hmac::<sha1::Sha1>::new_from_slice(secret) else {
        return u32::MAX;
    };
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    bin % 1_000_000
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for byte in data {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(value: &str) -> Result<Vec<u8>, ()> {
    let mut buffer = 0u32;
    let mut bits = 0;
    let mut out = Vec::new();
    for byte in value.as_bytes() {
        if *byte == b'=' {
            break;
        }
        let index = ALPHABET
            .iter()
            .position(|item| *item == byte.to_ascii_uppercase())
            .ok_or(())? as u32;
        buffer = (buffer << 5) | index;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if out.is_empty() {
        Err(())
    } else {
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(at(&secret, 59).as_deref(), Some("287082"));
        assert!(matches(&secret, "287082", 59));
        assert!(!matches(&secret, "287083", 59));
        assert!(!matches(&secret, "28708", 59));
    }
}
