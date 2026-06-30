//! # Authentication — Session Management & Credential Verification
//!
//! ## Security Model
//!
//! 1. **HMAC-signed session tokens** — `payload.signature` pair verified with
//!    HMAC-SHA256 using a 32-byte secret generated from OsRng at startup.
//! 2. **Argon2id password hashing** — memory-hard KDF, no rainbow tables.
//! 3. **Constant-time comparison** — prevents timing side-channels on hash checks.
//! 4. **Session Cookies** — Secure, HTTP-only, SameSite=Strict.
//! 5. **Thread-Safe** — RwLock for concurrent auth checks.

use askama::Template;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;
use argon2::{
    self,
    password_hash::{rand_core::OsRng, SaltString, PasswordHasher, PasswordVerifier},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use once_cell::sync::Lazy;

type HmacSha256 = Hmac<Sha256>;

/// 32-byte secret from OsRng. Fresh every startup. Never on disk.
/// Process restart = all sessions invalidated — by design.
static SESSION_SECRET: Lazy<[u8; 32]> = Lazy::new(|| {
    use rand::RngCore;
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
});

/// The login page template
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    pub error: Option<String>,
}

/// A user in our system
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct User {
    username: String,
    /// Argon2id PHC string (contains algorithm, params, salt, hash)
    password_hash: String,
}

/// The authentication manager
#[derive(Debug, Clone)]
pub struct AuthState {
    users: Arc<RwLock<Vec<User>>>,
}

impl AuthState {
    /// Creates a new authentication system.
    ///
    /// Accepts an initial admin password. Caller MUST provide a real password;
    /// there is no hardcoded default.
    pub fn new_with_password(admin_password: &str) -> Self {
        let mut users = Vec::new();
        users.push(User {
            username: "admin".to_string(),
            password_hash: hash_password(admin_password),
        });

        AuthState {
            users: Arc::new(RwLock::new(users)),
        }
    }

    /// Backwards-compatible constructor.
    ///
    /// Uses env var `ZTL_ADMIN_PASSWORD`. Panics if unset — forcing the
    /// operator to set a real password instead of shipping `admin:admin`.
    pub fn new() -> Self {
        let password = std::env::var("ZTL_ADMIN_PASSWORD")
            .expect("ZTL_ADMIN_PASSWORD env var must be set — no default credentials");
        Self::new_with_password(&password)
    }

    /// Validates credentials with constant-time hash comparison.
    pub async fn validate_user(&self, username: &str, password: &str) -> bool {
        let users = self.users.read().await;

        // Find user by username (not secret — no timing concern on lookup).
        let user = match users.iter().find(|u| u.username == username) {
            Some(u) => u,
            None => {
                // Spend time hashing anyway to prevent user-enumeration timing.
                let _ = hash_password(password);
                return false;
            }
        };

        verify_password(password, &user.password_hash)
    }
}

/// Hashes password with Argon2id. Returns PHC-format string containing
/// algorithm, version, params, salt, and hash — everything needed to verify.
pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(32768, 4, 4, None).unwrap(),
    );

    argon2
        .hash_password(password.as_bytes(), &salt)
        .expect("Argon2id hashing should not fail with valid params")
        .to_string()
}

/// Verifies a password against an Argon2id PHC string.
/// Uses the argon2 crate's built-in constant-time verification.
fn verify_password(password: &str, hash: &str) -> bool {
    let parsed_hash = match argon2::PasswordHash::new(hash) {
        Ok(h) => h,
        Err(_) => return false,
    };

    argon2::Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

/// Create an HMAC-signed session token.
///
/// Format: `<base64(payload)>.<base64(hmac)>`
///
/// Payload is `username:timestamp`. HMAC computed over the raw payload bytes
/// with the runtime SESSION_SECRET. Unforgeable without the secret.
pub fn create_session_token(username: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let payload = format!("{}:{}", username, timestamp);
    let payload_b64 = STANDARD.encode(payload.as_bytes());

    let mut mac = HmacSha256::new_from_slice(&*SESSION_SECRET)
        .expect("HMAC key length is always valid for SHA256");
    mac.update(payload_b64.as_bytes());
    let signature = mac.finalize().into_bytes();
    let sig_b64 = STANDARD.encode(&signature);

    format!("{}.{}", payload_b64, sig_b64)
}

/// Verify an HMAC-signed session token.
///
/// Returns `Some(username)` if the signature is valid and session is not
/// expired (24h). Returns `None` otherwise.
pub fn verify_session_token(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.splitn(2, '.').collect();
    if parts.len() != 2 {
        return None;
    }

    let payload_b64 = parts[0];
    let sig_b64 = parts[1];

    // Verify HMAC signature
    let sig_bytes = STANDARD.decode(sig_b64).ok()?;

    let mut mac = HmacSha256::new_from_slice(&*SESSION_SECRET).ok()?;
    mac.update(payload_b64.as_bytes());

    if mac.verify_slice(&sig_bytes).is_err() {
        return None; // Signature invalid — forged or tampered
    }

    // Decode payload and check expiry
    let payload_bytes = STANDARD.decode(payload_b64).ok()?;
    let payload_str = std::str::from_utf8(&payload_bytes).ok()?;

    // Parse "username:timestamp" — rsplitn(2, ':') gives [timestamp, username]
    let rparts: Vec<&str> = payload_str.rsplitn(2, ':').collect();
    if rparts.len() != 2 {
        return None;
    }

    let timestamp: u64 = rparts[0].parse().ok()?;
    let username = rparts[1];

    // Session expires after 24 hours
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    if now.saturating_sub(timestamp) > 86400 {
        return None; // Expired
    }

    Some(username.to_string())
}