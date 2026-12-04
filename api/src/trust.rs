use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

pub const TRUST_TTL_SECS: i64 = 60;
pub const CLOCK_SKEW_SECS: i64 = 30;
const MAX_PAYLOAD: usize = 1024;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub v: u8,
    pub from: String,
    pub to: String,
    pub exp: i64,
    pub jti: String,
}

pub struct TrustKeys {
    signing: SigningKey,
    pub public_b64: String,
}

impl TrustKeys {
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        let key_path = dir.join("account_trust.key");
        let signing = match read_seed(&key_path) {
            Ok(Some(seed)) => SigningKey::from_bytes(&seed),
            Ok(None) => {
                let signing = SigningKey::generate(&mut OsRng);
                write_seed(&key_path, signing.to_bytes())?;
                log::info!("generated account trust key");
                signing
            }
            Err(err) => return Err(err),
        };
        let public_b64 = STANDARD.encode(signing.verifying_key().to_bytes());
        let pub_path = dir.join("account_trust.pub");
        fs::write(&pub_path, format!("{public_b64}\n")).map_err(|err| err.to_string())?;
        Ok(Self {
            signing,
            public_b64,
        })
    }

    pub fn sign(&self, payload: &[u8]) -> [u8; 64] {
        self.signing.sign(payload).to_bytes()
    }

    pub fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = Signature::from_slice(signature) else {
            return false;
        };
        self.signing
            .verifying_key()
            .verify(payload, &signature)
            .is_ok()
    }
}

fn read_seed(path: &Path) -> Result<Option<[u8; 32]>, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let seed: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("{} is not a 32-byte seed", path.display()))?;
            Ok(Some(seed))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.to_string()),
    }
}

fn write_seed(path: &PathBuf, seed: [u8; 32]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|err| err.to_string())?;
    file.write_all(&seed).map_err(|err| err.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

pub fn issue(keys: &TrustKeys, from: &str, to: &str, exp: i64, jti: &str) -> Result<String, String> {
    let claims = Claims {
        v: 1,
        from: from.to_owned(),
        to: to.to_owned(),
        exp,
        jti: jti.to_owned(),
    };
    let payload = serde_json::to_vec(&claims).map_err(|err| err.to_string())?;
    let signature = keys.sign(&payload);
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload),
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Checks the signature, the claim shape, and the clock. Does not check the
/// single-use id; the database does that after the device rules pass.
pub fn open(keys: &TrustKeys, token: &str, now: i64) -> Option<Claims> {
    let (payload_b64, sig_b64) = token.split_once('.')?;
    if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return None;
    }
    let payload = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
    if payload.len() > MAX_PAYLOAD || signature.len() != 64 {
        return None;
    }
    if !keys.verify(&payload, &signature) {
        return None;
    }
    let claims: Claims = serde_json::from_slice(&payload).ok()?;
    if claims.v != 1 || !valid_id(&claims.from) || !valid_id(&claims.to) || !valid_jti(&claims.jti)
    {
        return None;
    }
    if claims.exp < now.saturating_sub(CLOCK_SKEW_SECS) {
        return None;
    }
    if claims.exp > now.saturating_add(TRUST_TTL_SECS + CLOCK_SKEW_SECS) {
        return None;
    }
    Some(claims)
}

pub fn valid_id(value: &str) -> bool {
    let len = value.len();
    (1..=64).contains(&len)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_jti(value: &str) -> bool {
    let len = value.len();
    (1..=64).contains(&len)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_field_order_has_no_username() {
        let claims = Claims {
            v: 1,
            from: "100".into(),
            to: "200".into(),
            exp: 3,
            jti: "jti-1".into(),
        };
        let bytes = serde_json::to_vec(&claims).unwrap();
        assert_eq!(
            bytes,
            br#"{"v":1,"from":"100","to":"200","exp":3,"jti":"jti-1"}"#
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("username"));
        assert!(!text.contains("alice"));
    }

    #[test]
    fn roundtrip_and_reject_tamper_expiry_and_unknown_field() {
        let dir = tempfile::tempdir().unwrap();
        let keys = TrustKeys::load_or_create(dir.path()).unwrap();
        let token = issue(&keys, "100", "200", 1_000, "once").unwrap();
        let claims = open(&keys, &token, 1_000).unwrap();
        assert_eq!(claims.from, "100");
        assert_eq!(claims.to, "200");

        let mut chars: Vec<u8> = token.into_bytes();
        chars[0] ^= 0x1;
        let tampered = String::from_utf8(chars).unwrap();
        assert!(open(&keys, &tampered, 1_000).is_none());

        let expired = issue(&keys, "100", "200", 1_000, "old").unwrap();
        assert!(open(&keys, &expired, 1_000 + TRUST_TTL_SECS + CLOCK_SKEW_SECS + 1).is_none());

        let issued = issue(&keys, "100", "200", 1_000, "extra").unwrap();
        let (payload_b64, sig) = issued.split_once('.').unwrap();
        let mut body = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
        body.pop();
        body.extend_from_slice(br#","username":"alice"}"#);
        let forged = format!("{}.{}", URL_SAFE_NO_PAD.encode(body), sig);
        assert!(open(&keys, &forged, 1_000).is_none());
    }

    #[test]
    fn dalek_signature_verifies_with_libsodium() {
        sodiumoxide::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let keys = TrustKeys::load_or_create(dir.path()).unwrap();
        let token = issue(&keys, "100", "200", 1_000, "once").unwrap();
        let (payload_b64, sig_b64) = token.split_once('.').unwrap();
        let payload = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
        let signature = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        let public = STANDARD.decode(&keys.public_b64).unwrap();
        let public = sodiumoxide::crypto::sign::PublicKey::from_slice(&public).unwrap();
        let signature = sodiumoxide::crypto::sign::Signature::from_bytes(&signature).unwrap();
        assert!(sodiumoxide::crypto::sign::verify_detached(
            &signature, &payload, &public
        ));
    }
}
