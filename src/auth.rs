//! Authentication Module
//! 
//! This module handles user authentication and session management for the ZLT application.
//! It provides a simple username/password authentication system with SHA-256 password hashing.
//! 
//! # Features
//! 
//! * Username/password authentication
//! * SHA-256 password hashing with base64 encoding
//! * Session management
//! * Login page template rendering
//! 
//! # Security
//! 
//! The module implements basic security measures:
//! * Password hashing using SHA-256
//! * Base64 encoding of hashed passwords
//! * In-memory user storage
//! * Concurrent access support through RwLock

use askama::Template;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;
use sha2::{Sha256, Digest};
use base64::{engine::general_purpose::STANDARD, Engine as _};

/// Template for rendering the login page
/// 
/// # Fields
/// 
/// * `error` - Optional error message to display on the login page
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    pub error: Option<String>,
}

/// Represents a user in the system
/// 
/// # Fields
/// 
/// * `username` - The user's username
/// * `password_hash` - Base64 encoded SHA-256 hash of the user's password
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct User {
    username: String,
    password_hash: String,
}

/// Manages authentication state and user data
/// 
/// # Fields
/// 
/// * `users` - Thread-safe storage for user data
#[derive(Debug, Clone)]
pub struct AuthState {
    users: Arc<RwLock<Vec<User>>>,
}

impl AuthState {
    /// Creates a new AuthState instance with a default admin user
    /// 
    /// The default credentials are:
    /// * Username: admin
    /// * Password: admin
    pub fn new() -> Self {
        let mut users = Vec::new();
        // Add default admin user
        users.push(User {
            username: "admin".to_string(),
            password_hash: hash_password("admin"),
        });
        
        AuthState {
            users: Arc::new(RwLock::new(users)),
        }
    }

    /// Validates user credentials
    /// 
    /// # Arguments
    /// 
    /// * `username` - The username to validate
    /// * `password` - The password to validate
    /// 
    /// # Returns
    /// 
    /// Returns true if the credentials are valid, false otherwise
    pub async fn validate_user(&self, username: &str, password: &str) -> bool {
        let users = self.users.read().await;
        let password_hash = hash_password(password);
        
        users.iter().any(|user| {
            user.username == username && user.password_hash == password_hash
        })
    }
}

/// Hashes a password using SHA-256 and encodes it in base64
/// 
/// # Arguments
/// 
/// * `password` - The password to hash
/// 
/// # Returns
/// 
/// Returns the base64 encoded SHA-256 hash of the password
pub fn hash_password(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    STANDARD.encode(hasher.finalize())
} 