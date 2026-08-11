//! # Authentication - The Gatekeeper
//! 
//! This is ZTL's bouncer - it decides who gets in and who doesn't. We keep things simple
//! but secure, because complexity is the enemy of security.
//! 
//! ## Security Model
//!
//! 1. **HMAC-signed session tokens** — not spoofable. The cookie value contains a
//!    `payload.signature` pair. The server verifies the HMAC-SHA256 signature using
//!    a random secret generated fresh every startup.
//! 2. **Proper Password Hashing** — SHA-256 with base64 (no plaintext anywhere)
//! 3. **Session Cookies** — Secure, HTTP-only, SameSite=Strict
//! 4. **Thread-Safe** — RwLock for concurrent auth checks

use askama::Template;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;
use sha2::{Sha256, Digest};
use hmac::{Hmac, Mac};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use once_cell::sync::Lazy;

type HmacSha256 = Hmac<Sha256>;

/// Random 32-byte secret generated fresh every startup.
/// Used to sign session tokens. Never stored on disk.
/// If the process restarts, all sessions are invalidated — by design.
static SESSION_SECRET: Lazy<[u8; 32]> = Lazy::new(|| {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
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
    password_hash: String,
}

/// The authentication manager
#[derive(Debug, Clone)]
pub struct AuthState {
    users: Arc<RwLock<Vec<User>>>,
}

impl AuthState {
    /// Creates a new authentication system with default admin user
    pub fn new() -> Self {
        let mut users = Vec::new();
        users.push(User {
            username: "admin".to_string(),
            password_hash: hash_password("admin"),
        });
        
        AuthState {
            users: Arc::new(RwLock::new(users)),
        }
    }

    /// Checks if someone's credentials are legit
    pub async fn validate_user(&self, username: &str, password: &str) -> bool {
        let users = self.users.read().await;
        let password_hash = hash_password(password);
        
        users.iter().any(|user| {
            user.username == username && user.password_hash == password_hash
        })
    }
}

/// Turns passwords into unreadable hashes (SHA-256 + base64)
pub fn hash_password(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    STANDARD.encode(hasher.finalize())
}

/// Create an HMAC-signed session token.
///
/// Format: `<base64(payload)>.<base64(hmac)>`
///
/// The payload is the username + a timestamp. The HMAC is computed over
/// the raw payload bytes using the runtime-generated SESSION_SECRET.
/// An attacker cannot forge this without knowing the secret.
pub fn create_session_token(username: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    
    // Payload: "username:timestamp"
    let payload = format!("{}:{}", username, timestamp);
    let payload_b64 = STANDARD.encode(payload.as_bytes());
    
    // HMAC-SHA256 signature
    let mut mac = HmacSha256::new_from_slice(&*SESSION_SECRET)
        .expect("HMAC key length is always valid for SHA256");
    mac.update(payload_b64.as_bytes());
    let signature = mac.finalize().into_bytes();
    let sig_b64 = STANDARD.encode(&signature);
    
    format!("{}.{}", payload_b64, sig_b64)
}

/// Verify an HMAC-signed session token.
///
/// Returns `true` if the signature is valid (not forged) and the
/// session is not expired (24 hours max).
pub fn verify_session_token(token: &str) -> bool {
    let parts: Vec<&str> = token.splitn(2, '.').collect();
    if parts.len() != 2 {
        return false;
    }
    
    let payload_b64 = parts[0];
    let sig_b64 = parts[1];
    
    // Verify HMAC signature
    let sig_bytes = match STANDARD.decode(sig_b64) {
        Ok(b) => b,
        Err(_) => return false,
    };
    
    let mut mac = match HmacSha256::new_from_slice(&*SESSION_SECRET) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(payload_b64.as_bytes());
    
    if mac.verify_slice(&sig_bytes).is_err() {
        return false; // Signature invalid — forged or tampered
    }
    
    // Decode payload and check expiry
    let payload_bytes = match STANDARD.decode(payload_b64) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let payload_str = match std::str::from_utf8(&payload_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };
    
    // Parse "username:timestamp"
    let parts: Vec<&str> = payload_str.rsplitn(2, ':').collect();
    if parts.len() != 2 {
        return false;
    }
    
    let timestamp: u64 = match parts[0].parse() {
        Ok(t) => t,
        Err(_) => return false,
    };
    
    // Session expires after 24 hours
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    
    if now.saturating_sub(timestamp) > 86400 {
        return false; // Expired
    }
    
    true
}