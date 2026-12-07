use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use rand::rngs::OsRng;

/// OWASP's Argon2id recommendation: 19 MiB, 2 iterations, 1 lane.
pub fn production_params() -> Result<Params, argon2::Error> {
    Params::new(19 * 1024, 2, 1, None)
}

fn active_params() -> Result<Params, argon2::Error> {
    // Tests use the minimum cost so the suite finishes. The hash format and
    // verify path are the same; `production_params` is what the binary uses.
    if cfg!(test) {
        Params::new(8, 1, 1, None)
    } else {
        production_params()
    }
}

pub struct PasswordChecker {
    argon: Argon2<'static>,
    dummy: String,
    /// Hashes run at once. Each takes 19 MiB and tens of milliseconds of CPU.
    slots: tokio::sync::Semaphore,
}

impl PasswordChecker {
    pub fn new() -> Result<Self, String> {
        let params = active_params().map_err(|err| err.to_string())?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);
        let dummy = argon
            .hash_password(b"hbbs-api-dummy-password", &salt)
            .map_err(|err| err.to_string())?
            .to_string();
        Ok(Self {
            argon,
            dummy,
            slots: tokio::sync::Semaphore::new(2),
        })
    }

    /// Waits for a hash to be allowed to run. A burst of sign-ins then waits here
    /// rather than holding every worker, or the memory of hundreds of hashes at once.
    pub async fn slot(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.slots.acquire().await.ok()
    }

    pub fn hash(&self, password: &str) -> Result<String, String> {
        let salt = SaltString::generate(&mut OsRng);
        self.argon
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|err| err.to_string())
    }

    pub fn verify(&self, password: &str, stored: &str) -> bool {
        match PasswordHash::new(stored) {
            Ok(parsed) => self
                .argon
                .verify_password(password.as_bytes(), &parsed)
                .is_ok(),
            Err(_) => false,
        }
    }

    /// Same cost as a real verify, so a missing user is not a fast answer.
    pub fn verify_dummy(&self, password: &str) {
        let _ = self.verify(password, &self.dummy);
    }
}
